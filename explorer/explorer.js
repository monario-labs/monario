"use strict";

const height = document.querySelector("#height");
const status = document.querySelector("#status");
const results = document.querySelector("#blocks");
const empty = document.querySelector("#empty");
const query = document.querySelector("#query");
const searchStatus = document.querySelector("#search-status");
const searchResult = document.querySelector("#search-result");
const networkPanel = document.querySelector("#network");
const mempoolPanel = document.querySelector("#mempool");
const historyList = document.querySelector("#history");
const historyStatus = document.querySelector("#history-status");
const historyPages = document.querySelector("#history-pages");
const viewTabs = document.querySelectorAll("[data-view-tab]");
const addressesList = document.querySelector("#addresses");
const addressesStatus = document.querySelector("#addresses-status");
const addressesPages = document.querySelector("#addresses-pages");
const hash = /^[0-9a-f]{64}$/;
const number = /^(0|[1-9][0-9]{0,19})$/;
const compactTarget = /^[0-9a-f]{8}$/;
const blockClock = new Intl.DateTimeFormat(undefined, {
  month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC",
});
const refreshInterval = 30_000;
let latest;
let searchRequest;
let historyRequest;
let historyState = {before: null, after: null, tip: null};
const lookupPage = 24;
const addressPage = 24;
let addressRequest;
let addressState = {tip: null};
let addressCursor = null;
let addressesLoaded = false;


function coinAmount(atoms) {
  const value = BigInt(atoms);
  const whole = value / 100_000_000n;
  const fraction = (value % 100_000_000n).toString().padStart(8, "0").replace(/0+$/, "");
  return whole.toLocaleString() + (fraction ? "." + fraction : "") + " MONAR";
}

function blockDate(timestamp) {
  const seconds = BigInt(timestamp);
  return seconds <= 8_640_000_000_000n ? new Date(Number(seconds) * 1000) : null;
}

function blockDetails(block) {
  const fields = [["Block hash", block.id], ["Parent block", block.parent]];
  if (block.header) {
    const {timestamp, size_bytes, version, bits, merkle_root} = block.header;
    const when = blockDate(timestamp);
    fields.push(
      ["Timestamp (UTC)", when ? when.toISOString() : timestamp + " Unix seconds"],
      ["Confirmations", BigInt(block.confirmations).toLocaleString()],
      ["Block size", size_bytes.toLocaleString() + " bytes"],
      ["Header version", String(version)],
      ["Compact target", "0x" + bits],
      ["Merkle root", merkle_root],
    );
  }
  fields.push(["Commitment", block.commitment]);
  return fields;
}

function transactionList(block) {
  const section = document.createElement("div");
  section.className = "transactions";
  const title = document.createElement("h3");
  title.textContent = block.transaction_count + (block.transaction_count === 1 ? " transaction" : " transactions");
  section.append(title);
  const list = document.createElement("ul");
  block.transaction_ids.forEach((id, index) => {
    const item = document.createElement("li");
    const label = document.createElement("strong");
    label.textContent = index === 0 ? "Coinbase" : "Transaction";
    const digest = document.createElement("code");
    digest.textContent = id;
    item.append(label, digest);
    if (index === 0) {
      for (const output of block.coinbase_outputs) {
        const payment = document.createElement("div");
        payment.className = "payment";
        const amount = document.createElement("span");
        const recipient = document.createElement("code");
        amount.textContent = coinAmount(output.atoms);
        recipient.textContent = output.address ?? "Nonstandard transparent output";
        payment.append(amount, recipient);
        item.append(payment);
      }
      if (block.coinbase_output_count > block.coinbase_outputs.length) {
        const note = document.createElement("p");
        note.textContent = "Showing the first eight transparent coinbase outputs.";
        item.append(note);
      }
    }
    list.append(item);
  });
  section.append(list);
  if (block.transaction_count > block.transaction_ids.length) {
    const note = document.createElement("p");
    note.textContent = "Showing the first 24 transactions in block order.";
    section.append(note);
  }
  return section;
}

function render() {
  if (!latest) return;
  const opened = new Set([...results.querySelectorAll("details[open]")].map(item => item.dataset.hash));
  const visible = latest.blocks;
  results.replaceChildren(...visible.map(block => {
    const row = document.createElement("li");
    const details = document.createElement("details");
    details.dataset.hash = block.id;
    details.open = opened.has(block.id);
    const title = document.createElement("summary");
    const label = document.createElement("strong");
    label.textContent = "#" + block.height;
    const id = document.createElement("code");
    id.textContent = block.id;
    title.append(label, id);
    if (block.header) {
      const when = blockDate(block.header.timestamp);
      if (when) {
        const time = document.createElement("time");
        time.dateTime = when.toISOString();
        time.textContent = blockClock.format(when) + " UTC";
        title.className = "timed";
        title.append(time);
      }
    }
    const fields = document.createElement("dl");
    for (const [name, value] of blockDetails(block)) {
      const term = document.createElement("dt");
      const description = document.createElement("dd");
      const formatted = document.createElement("code");
      term.textContent = name;
      formatted.textContent = value;
      description.append(formatted);
      fields.append(term, description);
    }
    details.append(title, fields);
    if (block.transaction_ids) details.append(transactionList(block));
    row.append(details);
    return row;
  }));
  empty.hidden = visible.length > 0;
  empty.textContent = "No mined blocks yet.";
}

function showHistoryPage(page, cursor = {before: null, after: null}) {
  historyState = {...cursor, tip: page.indexed_tip};
  MonarioLive.renderHistory(historyList, page.blocks);
  const count = page.blocks.length;
  if (count) {
    historyStatus.textContent = "Blocks #" + page.blocks[count - 1].height + "–#" + page.blocks[0].height +
      " · indexed through #" + page.indexed_height;
  } else {
    historyStatus.textContent = "No more indexed blocks in that direction.";
  }
  historyPages.replaceChildren();
  const older = element("button", "Older");
  older.type = "button";
  older.disabled = page.next_before === null;
  older.addEventListener("click", () => {
    if (page.next_before !== null) loadHistory({before: page.next_before, after: null});
  });
  const newer = element("button", "Newer");
  newer.type = "button";
  newer.disabled = !page.previous_after;
  newer.addEventListener("click", () => {
    if (page.previous_after) loadHistory({before: null, after: page.previous_after});
  });
  historyPages.append(older, newer);
}

async function loadHistory(cursor = {before: null, after: null}) {
  historyRequest?.abort();
  const request = new AbortController();
  historyRequest = request;
  const args = new URLSearchParams();
  if (cursor.before !== null) args.set("before", cursor.before);
  if (cursor.after !== null) args.set("after", cursor.after);
  historyStatus.textContent = "Loading indexed blocks…";
  try {
    const response = await fetch("api/blocks?" + args, {
      cache: "no-store", signal: AbortSignal.any([request.signal, AbortSignal.timeout(7000)]),
    });
    if (request.signal.aborted) return;
    if (!response.ok) {
      historyStatus.textContent = "Indexed block history is temporarily unavailable.";
      return;
    }
    const page = await response.json();
    if (request.signal.aborted) return;
    if (!MonarioLive.validBlockPage(page)) throw new Error("Invalid block page");
    const paging = cursor.before !== null || cursor.after !== null;
    if (paging && historyState.tip !== null && page.indexed_tip !== historyState.tip) {
      historyStatus.textContent = "The validated index changed while paging. Reloading the latest blocks.";
      loadHistory();
      return;
    }
    showHistoryPage(page, cursor);
  } catch {
    if (!request.signal.aborted) historyStatus.textContent = "Indexed block history is temporarily unavailable.";
  }
}

function showAddresses(page) {
  MonarioLive.renderAddresses(addressesList, page.addresses);
  addressesStatus.textContent = page.addresses.length
    ? "Confirmed transparent addresses in address order · indexed through block " + page.indexed_height
    : "No transparent address activity is indexed yet.";
  addressesPages.replaceChildren();
  if (addressCursor !== null) {
    const first = element("button", "First page");
    first.type = "button";
    first.addEventListener("click", () => {
      addressCursor = null;
      loadAddresses();
    });
    addressesPages.append(first);
  }
  if (page.next_after !== null) {
    const following = element("button", "More addresses");
    following.type = "button";
    following.addEventListener("click", () => loadAddresses(page.next_after));
    addressesPages.append(following);
  }
}

async function loadAddresses(after = null) {
  addressRequest?.abort();
  const request = new AbortController();
  addressRequest = request;
  const args = new URLSearchParams({limit: String(addressPage)});
  if (after !== null) args.set("after", after);
  addressesStatus.textContent = "Loading confirmed transparent addresses…";
  try {
    const response = await fetch("api/addresses?" + args, {
      cache: "no-store", signal: AbortSignal.any([request.signal, AbortSignal.timeout(7000)]),
    });
    if (request.signal.aborted) return;
    if (!response.ok) {
      addressesStatus.textContent = "Transparent addresses are temporarily unavailable.";
      return;
    }
    const page = await response.json();
    if (request.signal.aborted) return;
    if (!MonarioLive.validAddressPage(page)) throw new Error("Invalid address page");
    if (after !== null && addressState.tip !== null && page.indexed_tip !== addressState.tip) {
      addressCursor = null;
      addressesStatus.textContent = "The validated index changed while paging. Reloading the address list.";
      loadAddresses();
      return;
    }
    addressState.tip = page.indexed_tip;
    addressCursor = after;
    addressesLoaded = true;
    showAddresses(page);
  } catch {
    if (!request.signal.aborted) {
      addressesList.replaceChildren();
      addressesStatus.textContent = "Transparent addresses are temporarily unavailable.";
    }
  }
}

function showView(name, {focus = false, writeHistory = false} = {}) {
  if (name !== "addresses") name = "blocks";
  for (const tab of viewTabs) {
    const active = tab.dataset.viewTab === name;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    const panel = document.getElementById(tab.getAttribute("aria-controls"));
    if (panel) panel.hidden = !active;
    if (active && focus) tab.focus();
  }
  if (writeHistory && window.location.hash !== "#" + name) {
    window.history.pushState({view: name}, "", "#" + name);
  }
  if (name === "addresses" && !addressesLoaded) loadAddresses();
}

function viewFromHash() {
  return window.location.hash === "#addresses" ? "addresses" : "blocks";
}

async function refreshLive() {
  if (document.hidden) {
    window.setTimeout(refreshLive, refreshInterval);
    return;
  }
  try {
    const response = await fetch("api/summary", {cache: "no-store", signal: AbortSignal.timeout(7000)});
    if (!response.ok) throw new Error("Summary unavailable");
    const data = await response.json();
    if (!MonarioLive.validSummary(data)) throw new Error("Invalid summary");
    if (data.network) MonarioLive.renderNetwork(networkPanel, data.network);
    else networkPanel.replaceChildren(element("p", "Waiting for validated network data…"));
    if (data.mempool) MonarioLive.renderMempool(mempoolPanel, data.mempool);
    else mempoolPanel.replaceChildren(element("p", "Waiting for the node mempool…"));
    if ((historyState.before === null && historyState.after === null) || historyState.tip === null) {
      showHistoryPage({...data, previous_after: null});
    }
  } catch {
    networkPanel.replaceChildren(element("p", "Network estimates are temporarily unavailable."));
    mempoolPanel.replaceChildren(element("p", "The mempool view is temporarily unavailable."));
  } finally {
    window.setTimeout(refreshLive, refreshInterval);
  }
}

async function refresh() {
  if (document.hidden) {
    window.setTimeout(refresh, refreshInterval);
    return;
  }
  try {
    const response = await fetch("snapshot.json", {cache: "no-store", signal: AbortSignal.timeout(5000)});
    if (!response.ok) throw new Error("Snapshot unavailable");
    const data = await response.json();
    if (data?.network !== "testnet" || !isU64(data.height) || !isHash(data.tip) ||
        !Array.isArray(data.blocks) || data.blocks.length > 24 ||
        !data.blocks.every(block => block && isU64(block.height) &&
          [block.id, block.parent, block.commitment].every(isHash) &&
          (data.version === 3 ? validTransactions(block) && validHeader(block, data.height) :
            data.version === 2 ? validTransactions(block) : block.transaction_ids === undefined))) {
      throw new Error("Invalid snapshot");
    }
    const generated = new Date(data.generated_at);
    if (!Number.isFinite(generated.getTime())) throw new Error("Invalid snapshot date");
    const changed = latest?.tip !== data.tip || latest?.version !== data.version;
    latest = data;
    height.textContent = BigInt(data.height).toLocaleString();
    const age = Date.now() - generated.getTime();
    status.textContent = (age >= 120_000 ? "Showing an earlier snapshot. " : "") +
      "Last checked " + generated.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", timeZoneName: "short"});
    if (changed) render();
  } catch {
    status.textContent = latest ? "Refresh unavailable. Showing the last snapshot." : "Chain data is temporarily unavailable.";
  } finally {
    window.setTimeout(refresh, refreshInterval);
  }
}

function isHash(value) {
  return typeof value === "string" && hash.test(value);
}

function isU64(value) {
  return typeof value === "string" && number.test(value) && BigInt(value) < 1n << 64n;
}

function validHeader(block, tip) {
  const header = block.header;
  return header && isU64(header.timestamp) && isHash(header.merkle_root) &&
    Number.isInteger(header.version) && header.version >= 0 && header.version < 2 ** 32 &&
    typeof header.bits === "string" && compactTarget.test(header.bits) &&
    Number.isInteger(header.size_bytes) && header.size_bytes >= 145 && header.size_bytes <= 5_000_000 &&
    isU64(block.confirmations) && BigInt(block.height) <= BigInt(tip) &&
    BigInt(block.confirmations) === BigInt(tip) - BigInt(block.height) + 1n;
}

function validTransactions(block) {
  return Number.isSafeInteger(block.transaction_count) && block.transaction_count >= 1 &&
    Array.isArray(block.transaction_ids) && block.transaction_ids.length === Math.min(24, block.transaction_count) &&
    block.transaction_ids.every(isHash) &&
    Number.isSafeInteger(block.coinbase_output_count) && block.coinbase_output_count >= 0 &&
    Array.isArray(block.coinbase_outputs) && block.coinbase_outputs.length === Math.min(8, block.coinbase_output_count) &&
    block.coinbase_outputs.every(output => output && typeof output.atoms === "string" && number.test(output.atoms) &&
      (output.address === null || (typeof output.address === "string" && /^testmont1[023456789acdefghjklmnpqrstuvwxyz]{40,60}$/.test(output.address))));
}

function element(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function lookupLink(value, label = value) {
  const link = element("button", label);
  link.type = "button";
  link.className = "lookup-link";
  link.addEventListener("click", () => {
    query.value = value;
    search(value);
  });
  return link;
}

function lookupFields(parent, options) {
  const table = element("dl");
  for (const [name, value] of options) {
    const entry = element("dd");
    entry.append(typeof value === "string" ? element("code", value) : value);
    table.append(element("dt", name), entry);
  }
  parent.append(table);
}

function lookupList(parent, label, items) {
  parent.append(element("h3", label));
  const list = element("ul");
  list.className = "lookup-list";
  for (const row of items) {
    const item = element("li");
    item.append(...row);
    list.append(item);
  }
  parent.append(list);
}

function pagination(parent, term, offset, total) {
  const nav = element("div");
  nav.className = "lookup-pages";
  for (const [label, next] of [["Previous", Math.max(0, offset - lookupPage)], ["Next", offset + lookupPage]]) {
    const button = element("button", label);
    button.type = "button";
    button.disabled = (label === "Previous" ? offset === 0 : next >= total);
    button.addEventListener("click", () => search(term, next));
    nav.append(button);
  }
  if (total > lookupPage) parent.append(nav);
}

function showLookup(result, indexed, term, offset, before) {
  searchResult.replaceChildren();
  searchResult.hidden = false;
  const depth = value => (BigInt(indexed) - BigInt(value) + 1n).toLocaleString();
  if (result.type === "block") {
    searchResult.append(element("h2", "Block #" + result.height));
    const block = {...result, confirmations: (BigInt(indexed) - BigInt(result.height) + 1n).toString(),
      commitment: result.header?.commitment ?? "—"};
    const fields = blockDetails(block).map(([label, value]) =>
      [label, label === "Parent block" && isHash(value) ? lookupLink(value) : value ?? "—"]);
    lookupFields(searchResult, fields);
    lookupList(searchResult, result.transaction_count + " transactions",
      result.transactions.map((id, index) => [
        element("span", offset + index === 0 ? "Coinbase" : "Transaction"),
        lookupLink(id),
      ]));
    pagination(searchResult, term, offset, result.transaction_count);
  } else if (result.type === "transaction") {
    searchResult.append(element("h2", result.coinbase ? "Coinbase transaction" : "Transaction"));
    lookupFields(searchResult, [
      ["Transaction ID", result.id], ["Block", lookupLink(result.block, "#" + result.height)],
      ["Confirmations", depth(result.height)], ["Size", result.size_bytes.toLocaleString() + " bytes"],
    ]);
    if (result.shielded) searchResult.append(element("p", "Shielded payment details are private."));
    for (const [name, records] of [["Inputs", result.inputs], ["Outputs", result.outputs]]) {
      if (!records.length) continue;
      lookupList(searchResult, name, records.map(entry => [
        entry.address ? lookupLink(entry.address) : element("span", "Nonstandard transparent script"),
        element("strong", coinAmount(entry.atoms)),
        name === "Inputs" ? lookupLink(entry.id, "Previous transaction") :
          entry.spent_by ? lookupLink(entry.spent_by, "Spent") : element("span", "Unspent"),
      ]));
    }
    pagination(searchResult, term, offset, Math.max(result.input_count, result.output_count));
  } else {
    searchResult.append(element("h2", "Transparent address"));
    const fields = [
      ["Address", result.id], ["Confirmed balance", coinAmount(result.balance)],
      ["Total received", coinAmount(result.received)], ["Total sent", coinAmount(result.sent)],
    ];
    const counts = [result.transaction_count, result.received_transaction_count,
      result.sent_transaction_count];
    const counted = counts.every(value => Number.isSafeInteger(value) && value >= 0) &&
      result.count_scope === "confirmed-unique-transactions-including-self-and-change";
    if (counted) {
      fields.push(
        ["Transactions", counts[0].toLocaleString()],
        ["Received in", counts[1].toLocaleString() + (counts[1] === 1 ? " transaction" : " transactions")],
        ["Sent from", counts[2].toLocaleString() + (counts[2] === 1 ? " transaction" : " transactions")],
      );
    }
    lookupFields(searchResult, fields);
    searchResult.append(element("p",
      "Explorer balance includes confirmed unspent outputs that may still be immature. " +
      "Your wallet’s Available now balance excludes mining rewards until coinbase maturity."));
    if (counted) {
      searchResult.append(element("p",
        "Counts are unique confirmed transactions. A transaction that spends from and also pays back " +
        "to this address (change or a self-send) is counted once in each direction."));
    }
    lookupList(searchResult, "Transactions", result.transactions.map(entry => [
      lookupLink(entry.id), lookupLink(entry.height, "#" + entry.height),
      element("span", "+" + coinAmount(entry.received) + " / −" + coinAmount(entry.sent)),
    ]));
    if (!result.transactions.length) searchResult.append(element("p", "No confirmed activity."));
    const nav = element("div");
    nav.className = "lookup-pages";
    for (const [label, cursor] of [["Latest", before ? "" : null], ["Older", result.next]]) {
      if (cursor === null) continue;
      const button = element("button", label);
      button.type = "button";
      button.addEventListener("click", () => search(term, 0, cursor));
      nav.append(button);
    }
    searchResult.append(nav);
  }
}

async function search(term, offset = 0, before = "") {
  searchRequest?.abort();
  const request = new AbortController();
  searchRequest = request;
  const value = term.trim().toLowerCase();
  searchResult.hidden = true;
  if (value.startsWith("testmonz1")) {
    searchStatus.textContent = "A shielded address has no public balance or transaction history.";
    return;
  }
  searchStatus.textContent = "Looking up confirmed chain data…";
  const args = new URLSearchParams({q: value, offset: String(offset)});
  if (before) args.set("before", before);
  try {
    const response = await fetch("api/search?" + args, {
      cache: "no-store", signal: AbortSignal.any([request.signal, AbortSignal.timeout(7000)]),
    });
    if (request.signal.aborted) return;
    if (!response.ok) {
      searchStatus.textContent = response.status === 400
        ? "Enter a block height, full hash, transaction ID, or transparent Testnet address."
        : response.status === 404 ? "No matching record through the indexed height."
          : "Chain lookup is temporarily unavailable.";
      return;
    }
    const {indexed_height, result} = await response.json();
    if (request.signal.aborted) return;
    if (!isU64(indexed_height) || !["block", "transaction", "address"].includes(result?.type)) {
      throw new Error("Invalid index response");
    }
    showLookup(result, indexed_height, value, offset, before);
    const catchingUp = latest && BigInt(indexed_height) < BigInt(latest.height);
    searchStatus.textContent = "Indexed through block " + indexed_height +
      (catchingUp ? " · Catching up to the validated tip" : "");
  } catch {
    if (!request.signal.aborted) {
      searchResult.hidden = true;
      searchStatus.textContent = "Chain lookup is temporarily unavailable.";
    }
  }
}

const searchForm = document.querySelector("#search");
searchForm.addEventListener("submit", event => {
  event.preventDefault();
  search(query.value);
});
historyList.addEventListener("click", event => {
  const button = event.target.closest("button[data-term]");
  if (!button) return;
  query.value = button.dataset.term;
  search(button.dataset.term);
});
addressesList.addEventListener("click", event => {
  const button = event.target.closest("button[data-term]");
  if (!button) return;
  query.value = button.dataset.term;
  search(button.dataset.term);
});
for (const tab of viewTabs) {
  tab.addEventListener("click", () => showView(tab.dataset.viewTab, {writeHistory: true}));
  tab.addEventListener("keydown", event => {
    const current = Array.from(viewTabs).indexOf(tab);
    let next;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (current + 1) % viewTabs.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (current + viewTabs.length - 1) % viewTabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = viewTabs.length - 1;
    else return;
    event.preventDefault();
    showView(viewTabs[next].dataset.viewTab, {focus: true, writeHistory: true});
  });
}
window.addEventListener("popstate", () => showView(viewFromHash()));
showView(viewFromHash());
refresh();
refreshLive();
