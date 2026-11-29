# Transaction expiry heights

Monario v6 transactions carry an eight-byte little-endian absolute expiry
height; zero means no expiry. The full value is committed in transaction IDs,
transparent signatures, and Ironwood spend and binding signatures. A distinct
`MON7` branch identifier rejects transactions using the prior encoding.
Coinbase expiry equals its full block height. Wallet construction requires a
finite expiry within 100 blocks of its validated next height.
The transaction backend's public `expiry_height()` accessor returns the full
64-bit value; the explicitly named Monario alias returns the same value.

Wallet reservation records support eight-byte expiry and read earlier records,
retaining signed bytes and input claims. The consensus profile binds the new
branch; previous development chains, transactions, profiles and cached state
are incompatible. Keep existing wallet seeds and backups safely.

The pinned registry transaction backend is replaced in the workspace by the
local `vendor/monario-zcash-primitives` adaptation. It widens v6 expiry while
leaving older upstream transaction formats on their original widths. This is a
Monario-specific protocol modification; it is not independently audited or a
claim of upstream interoperability. Block heights remain limited to `i64::MAX`
by durable storage. No genesis, mining or live network is created by tests.
