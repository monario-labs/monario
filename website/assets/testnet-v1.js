"use strict";

(() => {
  const height = document.querySelector("#testnet-height");
  const unavailable = document.querySelector("#testnet-unavailable");
  const updated = document.querySelector("#testnet-updated");
  const locale = document.documentElement.lang || "en";
  const profile = "b98e1a569780fb47a7ac68e284525da49e13267224eec5029b90a9970d989d18";
  const interval = 30_000;
  const maxAge = 120_000;
  const number = new Intl.NumberFormat(locale);
  const clock = new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "2-digit" });

  async function refresh() {
    try {
      const response = await fetch("https://explorer.monario.org/snapshot.json", {
        cache: "no-store", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(5_000),
      });
      if (!response.ok) throw new Error("Explorer unavailable");
      const snapshot = await response.json();
      const observed = new Date(snapshot.generated_at);
      const age = Date.now() - observed.getTime();
      if (snapshot.network !== "testnet" || snapshot.profile !== profile ||
          typeof snapshot.height !== "string" || !/^[1-9][0-9]{0,19}$/.test(snapshot.height) ||
          !Number.isFinite(age) || age < -30_000 || age > maxAge) {
        throw new Error("Invalid or stale explorer snapshot");
      }
      const block = BigInt(snapshot.height);
      if (block >= 1n << 64n) throw new Error("Invalid block height");
      height.textContent = number.format(block);
      updated.dateTime = observed.toISOString();
      updated.textContent = clock.format(observed);
      updated.hidden = false;
      unavailable.hidden = true;
    } catch {
      height.textContent = "—";
      updated.hidden = true;
      unavailable.hidden = false;
    } finally {
      window.setTimeout(refresh, interval);
    }
  }

  refresh();
})();
