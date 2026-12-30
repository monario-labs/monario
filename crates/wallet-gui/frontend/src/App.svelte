<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import {
    ArrowDownLeft,
    ArrowLeftRight,
    ArrowUpRight,
    CircleHelp,
    Cpu,
    Gauge,
    LayoutDashboard,
    LockKeyhole,
    Moon,
    Pickaxe,
    Settings2,
    ShieldCheck,
    Sun,
    WalletCards,
  } from 'lucide-svelte';

  type Page = 'Overview' | 'Send' | 'Receive' | 'Mining' | 'Node' | 'Settings';
  type Snapshot = {
    version: string;
    network: string;
    wallet_name: string | null;
    locked: boolean;
    appearance: 'system' | 'light' | 'dark';
    node_running: boolean | null;
  };

  const links: { group: string; page: Page; icon: typeof LayoutDashboard }[] = [
    { group: 'WALLET', page: 'Overview', icon: LayoutDashboard },
    { group: 'WALLET', page: 'Send', icon: ArrowUpRight },
    { group: 'WALLET', page: 'Receive', icon: ArrowDownLeft },
    { group: 'NETWORK', page: 'Mining', icon: Pickaxe },
    { group: 'NETWORK', page: 'Node', icon: Gauge },
    { group: 'MORE', page: 'Settings', icon: Settings2 },
  ];

  let page: Page = 'Overview';
  let snapshot: Snapshot | null = null;
  let password = '';
  let error = '';
  let busy = false;
  let theme = 'system';

  async function refresh() {
    try {
      snapshot = await invoke<Snapshot>('desktop_snapshot');
      theme = snapshot.appearance;
      document.documentElement.dataset.theme = theme === 'light' ? 'light' : 'dark';
    } catch (reason) {
      if (import.meta.env.DEV && !isTauri()) {
        snapshot = {
          version: 'preview',
          network: 'Testnet',
          wallet_name: 'launch-rewards',
          locked: true,
          appearance: 'system',
          node_running: null,
        };
        document.documentElement.dataset.theme = 'dark';
        return;
      }
      error = String(reason);
    }
  }

  async function unlock() {
    if (busy || !password || snapshot?.version === 'preview') return;
    busy = true;
    error = '';
    try {
      snapshot = await invoke<Snapshot>('unlock_wallet', { password });
      password = '';
    } catch (reason) {
      error = String(reason);
    } finally {
      busy = false;
    }
  }

  async function lockWallet() {
    try {
      snapshot = await invoke<Snapshot>('lock_wallet');
      page = 'Overview';
    } catch (reason) {
      error = String(reason);
    }
  }

  async function setTheme(next: string) {
    theme = next;
    document.documentElement.dataset.theme = next === 'light' ? 'light' : 'dark';
    if (snapshot?.version === 'preview') return;
    try {
      snapshot = await invoke<Snapshot>('set_appearance', { appearance: next });
    } catch (reason) {
      error = String(reason);
    }
  }

  void refresh();
</script>

<svelte:head><title>Monario Wallet</title></svelte:head>

<div class="shell">
  <header class="topbar">
    <a class="brand" href="#overview" onclick={() => (page = 'Overview')} aria-label="Monario overview">
      <img src="/monario-mark.png" alt="" />
      <span>MONARIO</span>
    </a>
    <div class="network">{snapshot?.network ?? 'Testnet'} <span class="chevron">⌄</span></div>
    <div class:offline={!snapshot?.node_running} class="node-state">
      <i></i>{snapshot?.node_running === true ? 'Node running' : snapshot?.node_running === false ? 'Node stopped' : 'Node status unavailable'}
    </div>
    <div class="top-spacer"></div>
    <label class="theme-picker" aria-label="Appearance">
      {#if theme === 'light'}<Sun size={15} />{:else}<Moon size={15} />{/if}
      <select bind:value={theme} onchange={(event) => setTheme(event.currentTarget.value)}>
        <option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option>
      </select>
    </label>
    <div class="wallet-name">{snapshot?.wallet_name ?? 'Choose wallet'}</div>
    {#if snapshot?.version === 'preview'}<span class="preview-badge">Visual preview</span>{/if}
    {#if snapshot && !snapshot.locked}
      <button class="quiet-button" onclick={lockWallet}><LockKeyhole size={15} />Lock</button>
    {:else}
      <span class="locked-label">Wallet locked</span>
    {/if}
  </header>

  <aside class="rail" aria-label="Wallet navigation">
    <div class="rail-scroll">
      {#each ['WALLET', 'NETWORK', 'MORE'] as group}
        <section class="nav-group" aria-label={group}>
          <h2>{group}</h2>
          {#each links.filter((link) => link.group === group) as link}
            <button class:active={page === link.page} class="nav-link" onclick={() => (page = link.page)}>
              <link.icon size={17} strokeWidth={1.7} /><span>{link.page}</span>
            </button>
          {/each}
        </section>
      {/each}
    </div>
    <div class="rail-footer"><ShieldCheck size={15} /><span>Keys stay on this device</span></div>
  </aside>

  <main class="workspace">
    {#if snapshot?.locked}
      <section class="unlock-wrap">
        <div class="unlock-card">
          <section class="unlock-intro">
            <div class="intro-brand"><img src="/monario-mark.png" alt="" /><span>MONARIO</span></div>
            <div class="intro-copy">
              <p class="eyebrow">YOUR WALLET, YOURS</p>
              <h1>Welcome<br />back.</h1>
              <p>Unlock to see your balance, manage your addresses, and continue where you left off.</p>
            </div>
            <div class="local-seal"><ShieldCheck size={17} /><span>Wallet keys stay on this device</span></div>
            <div class="intro-orbit" aria-hidden="true"><span></span><span></span><span></span></div>
          </section>
          <section class="unlock-form-pane">
            <div class="unlock-context">
              <span class="network-mark"></span>
              <span>{snapshot.wallet_name ?? 'MONARIO WALLET'}</span>
              <span class="context-divider">/</span>
              <span>{snapshot.network}</span>
            </div>
            <div class="unlock-form-content">
              <div class="form-mark"><LockKeyhole size={19} /></div>
              <p class="eyebrow">SECURE ACCESS</p>
              <h2>Unlock your wallet</h2>
              <p class="muted">Enter your password to continue.</p>
              <form onsubmit={(event) => { event.preventDefault(); void unlock(); }}>
                <label for="wallet-password">Password</label>
                <input id="wallet-password" type="password" autocomplete="current-password" bind:value={password} disabled={snapshot.version === 'preview'} placeholder={snapshot.version === 'preview' ? 'Open the desktop wallet to unlock' : 'Enter your wallet password'} />
                <button class="primary-button" disabled={busy || !password || snapshot.version === 'preview'}>{snapshot.version === 'preview' ? 'Unlock in desktop app' : busy ? 'Unlocking…' : 'Unlock wallet'}<ArrowUpRight size={16} /></button>
              </form>
              {#if error}<p class="error" role="alert">{error}</p>{/if}
            </div>
            <div class="unlock-footnote"><ShieldCheck size={14} /><span>{snapshot.version === 'preview' ? 'Visual preview only · no wallet data loaded' : 'Encrypted locally. Never sent to Monario.'}</span></div>
          </section>
        </div>
      </section>
    {:else if snapshot}
      <div class="page-heading">
        <div><p class="eyebrow">MONARIO WALLET</p><h1>{page === 'Overview' ? 'Your wallet' : page}</h1></div>
        <button class="quiet-button" onclick={refresh}><ArrowLeftRight size={15} />Refresh</button>
      </div>
      {#if page === 'Overview'}
        <section class="balance-row">
          <div><h2>Available balance</h2><div class="balance">— <small>MONAR</small></div><p class="muted">Balance updates automatically from your validated chain.</p></div>
          <div class="actions"><button class="primary-button" onclick={() => (page = 'Send')}><ArrowUpRight size={16} />Send</button><button class="quiet-button" onclick={() => (page = 'Receive')}><ArrowDownLeft size={16} />Receive</button></div>
        </section>
        <div class="dashboard-grid">
          <section class="panel activity-panel"><div class="panel-heading"><h2>Recent activity</h2><button class="text-button">View all</button></div><div class="empty-state"><span class="empty-icon"><ArrowLeftRight size={18} /></span><p>No transactions yet</p><small>Your payments and mining rewards will appear here.</small></div></section>
          <section class="panel node-panel"><div class="panel-heading"><h2>Network</h2><span class="status-tag"><i></i>{snapshot.node_running === true ? 'Online' : snapshot.node_running === false ? 'Stopped' : 'Status unavailable'}</span></div><div class="metric"><span>Connected node</span><strong>Local node</strong></div><div class="metric"><span>Network</span><strong>{snapshot.network}</strong></div><button class="text-button" onclick={() => (page = 'Node')}>Open node details <span>→</span></button></section>
        </div>
      {:else if page === 'Send'}
        <section class="panel form-panel"><div class="panel-heading"><div><h2>Send MONAR</h2><p class="muted">Transfer to a transparent or private address.</p></div></div><label>Recipient address<input placeholder="Paste a MONAR address" /></label><div class="form-grid"><label>Amount<input inputmode="decimal" placeholder="0.00" /></label><label>Fee<input inputmode="decimal" value="0.001" /></label></div><p class="muted">Choose your funding pool and review the payment before signing.</p><button class="primary-button" disabled>Review payment</button></section>
      {:else if page === 'Receive'}
        <section class="panel form-panel"><div class="panel-heading"><div><h2>Receive MONAR</h2><p class="muted">Create a fresh address to share with the sender.</p></div></div><div class="receive-options"><button class="quiet-button">Transparent address</button><button class="quiet-button">Private address</button></div><div class="empty-state"><span class="empty-icon"><WalletCards size={18} /></span><p>No address created yet</p><small>Your new address will appear here.</small></div></section>
      {:else if page === 'Mining'}
        <section class="panel form-panel"><div class="panel-heading"><div><h2>Mining</h2><p class="muted">Mine MONAR with your CPU.</p></div><span class="status-tag"><i></i>Node managed</span></div><div class="metric"><span>Mining mode</span><strong>Solo</strong></div><label>Payout address<input placeholder="Transparent payout address" /></label><label>CPU workers<div class="worker-control"><Cpu size={16} /><input type="number" min="1" max="32" value="1" /></div></label><button class="primary-button" disabled>Start mining</button></section>
      {:else if page === 'Node'}
        <section class="panel form-panel"><div class="panel-heading"><div><h2>Local node</h2><p class="muted">View and manage the Monario node from your wallet.</p></div><span class="status-tag"><i></i>{snapshot.node_running === true ? 'Running' : snapshot.node_running === false ? 'Stopped' : 'Status unavailable'}</span></div><div class="metric"><span>Network</span><strong>{snapshot.network}</strong></div><div class="metric"><span>Node startup</span><strong>Not connected yet</strong></div></section>
      {:else}
        <section class="panel form-panel"><div class="panel-heading"><div><h2>Settings</h2><p class="muted">Appearance and wallet preferences.</p></div></div><label>Appearance<select bind:value={theme} onchange={(event) => setTheme(event.currentTarget.value)}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label><div class="settings-note"><CircleHelp size={16} /><span>Your wallet remains encrypted on this device.</span></div></section>
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
    {:else}
      <div class="loading">Loading your wallet…</div>
    {/if}
  </main>
</div>
