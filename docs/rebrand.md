# Monario identity and compatibility

Monario (MONAR) uses its own consensus domains, address prefixes, wallet
derivation domains, storage identifiers, and wire formats. The transaction
signing branch identifier is `MON7` (`0x374e4f4d` in little-endian bytes).

These identifiers are consensus- and recovery-sensitive. Existing wallets,
backups, databases, addresses, transactions, checkpoints, and signed artifacts
created with incompatible development versions must not be assumed to work.
Keep any existing seed and backup safely: this project provides no migration.

The monetary policy specifies a 90-second block target, a 5,000,000-byte
maximum block, a 7.7 MONAR initial subsidy, exactly 21,000,000 MONAR issued by
the end of the 15-year main era, and a perpetual 0.2 MONAR tail emission. The
tail means lifetime issuance has no hard ceiling. No genesis or live network has
been created, and this implementation has not been independently audited.
