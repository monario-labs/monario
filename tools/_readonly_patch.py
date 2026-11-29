"""Temporary patcher: read-only ledger access."""

LEDGER = "crates/node/src/mining/pool/ledger.rs"
VERIFY = "crates/node/src/cli/pool_verify.rs"
STATUS = "crates/node/src/cli/pool_status.rs"


def edit(path, old, new):
    with open(path, "rb") as f:
        text = f.read().decode("utf-8")
    crlf = "\r\n" in text
    o = old.replace("\n", "\r\n") if crlf else old
    n = new.replace("\n", "\r\n") if crlf else new
    count = text.count(o)
    if count != 1:
        raise SystemExit(f"{path}: expected 1 match, found {count}: {old[:60]!r}")
    with open(path, "wb") as f:
        f.write(text.replace(o, n).encode("utf-8"))
    print("patched", path)


edit(
    LEDGER,
    """    /// Open an existing ledger without creating or replacing anything.
    pub fn open(path: &Path, pool: [u8; JOB_BYTES], limits: Limits) -> Result<Self, Error> {
        valid(limits)?;
        existing(path)?;
        let db = Connection::open_with_flags(path, flags()).map_err(|_| Error::Storage)?;
        configure(&db)?;
        let application: i64 = db
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(|_| Error::Storage)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|_| Error::Storage)?;
        if application != APPLICATION_ID || version != VERSION {
            return Err(Error::Storage);
        }
        let row: Option<(Vec<u8>, i64, i64)> = db
            .query_row(
                "SELECT pool_id, shares, clients FROM metadata WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| Error::Storage)?;
        let Some((stored, shares, clients)) = row else {
            return Err(Error::Storage);
        };
        if stored.as_slice() != pool {
            return Err(Error::PoolMismatch);
        }
        if shares < 0 || clients < 0 {
            return Err(Error::Storage);
        }
        if shares as u64 > limits.max_shares || clients as u64 > limits.max_clients {
            return Err(Error::Capacity);
        }
        Ok(Self { db, pool, limits })
    }""",
    """    /// Open an existing ledger without creating or replacing anything.
    pub fn open(path: &Path, pool: [u8; JOB_BYTES], limits: Limits) -> Result<Self, Error> {
        valid(limits)?;
        existing(path)?;
        let db = Connection::open_with_flags(path, flags()).map_err(|_| Error::Storage)?;
        configure(&db)?;
        verify(&db, pool, limits)?;
        Ok(Self { db, pool, limits })
    }

    /// Open an existing ledger read-only. Preflight, verification and payment
    /// planning can observe a live server without any write capability.
    pub fn open_read_only(
        path: &Path,
        pool: [u8; JOB_BYTES],
        limits: Limits,
    ) -> Result<Self, Error> {
        valid(limits)?;
        existing(path)?;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Storage)?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Storage)?;
        verify(&db, pool, limits)?;
        Ok(Self { db, pool, limits })
    }""",
)

edit(
    LEDGER,
    """fn flags() -> OpenFlags {""",
    """/// Validate identity, schema version and recorded bounds without writing.
fn verify(db: &Connection, pool: [u8; JOB_BYTES], limits: Limits) -> Result<(), Error> {
    let application: i64 = db
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|_| Error::Storage)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| Error::Storage)?;
    if application != APPLICATION_ID || version != VERSION {
        return Err(Error::Storage);
    }
    let row: Option<(Vec<u8>, i64, i64)> = db
        .query_row(
            "SELECT pool_id, shares, clients FROM metadata WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| Error::Storage)?;
    let Some((stored, shares, clients)) = row else {
        return Err(Error::Storage);
    };
    if stored.as_slice() != pool {
        return Err(Error::PoolMismatch);
    }
    if shares < 0 || clients < 0 {
        return Err(Error::Storage);
    }
    if shares as u64 > limits.max_shares || clients as u64 > limits.max_clients {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn flags() -> OpenFlags {""",
)

edit(
    LEDGER,
    """    #[test]
    fn clients_are_ordered_and_match_credited_units() {""",
    """    #[test]
    fn read_only_open_reads_but_cannot_write() {
        let dir = private_tempdir();
        let path = dir.path().join("pool.sqlite");
        let writer = paid_ledger(&path);
        drop(writer);
        let mut ledger = Ledger::open_read_only(&path, [9; 32], limits()).unwrap();
        assert_eq!(ledger.total(client(7)).unwrap(), 60);
        assert_eq!(ledger.available(client(8)).unwrap(), 40);
        assert!(
            ledger
                .settle(
                    9,
                    &[Payout {
                        client: client(7),
                        units: 1,
                        atoms: 1
                    }]
                )
                .is_err()
        );
        drop(ledger);
        assert!(matches!(
            Ledger::open_read_only(&path, [8; 32], limits()),
            Err(Error::PoolMismatch)
        ));
    }

    #[test]
    fn clients_are_ordered_and_match_credited_units() {""",
)

edit(
    VERIFY,
    "    crate::mining::pool::ledger::Ledger::open(&path, pool_id, limits).map_err(|error| match error {\n        crate::mining::pool::ledger::Error::PoolMismatch => Error::Configuration,\n        _ => Error::Storage,\n    })",
    "    crate::mining::pool::ledger::Ledger::open_read_only(&path, pool_id, limits).map_err(\n        |error| match error {\n            crate::mining::pool::ledger::Error::PoolMismatch => Error::Configuration,\n            _ => Error::Storage,\n        },\n    )",
)

edit(
    STATUS,
    "    let ledger = crate::mining::pool::ledger::Ledger::open(&path, pool_id, limits).map_err(\n        |error| match error {\n            crate::mining::pool::ledger::Error::PoolMismatch => Error::Configuration,\n            _ => Error::Storage,\n        },\n    )?;",
    "    let ledger =\n        crate::mining::pool::ledger::Ledger::open_read_only(&path, pool_id, limits).map_err(\n            |error| match error {\n                crate::mining::pool::ledger::Error::PoolMismatch => Error::Configuration,\n                _ => Error::Storage,\n            },\n        )?;",
)
