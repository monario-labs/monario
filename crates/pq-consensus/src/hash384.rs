//! Domain-separated 384-bit hash primitives for post-quantum profiles.
use sha2::{Digest as _, Sha384};

/// Full-width SHA-384 output used by experimental PQ commitments.
pub type Digest384 = [u8; 48];

/// Hash the exact concatenation used by the version-2 PQ profile.
///
/// New wire formats should use [`hash_framed`] so part boundaries are explicit.
pub(crate) fn hash_legacy(domain: &[u8], parts: &[&[u8]]) -> Digest384 {
    let mut hasher = Sha384::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Hash a domain and unambiguous, length-prefixed parts for new wire formats.
pub fn hash_framed(domain: &[u8], parts: &[&[u8]]) -> Digest384 {
    let mut hasher = Sha384::new();
    hasher.update((domain.len() as u64).to_be_bytes());
    hasher.update(domain);
    hasher.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha384_framed_hash_is_48_bytes_domain_separated_and_unambiguous() {
        let first = hash_framed(b"Monario/test/v1", &[b"ab", b"c"]);
        assert_eq!(first.len(), 48);
        assert_ne!(first, hash_framed(b"Monario/test/v1", &[b"a", b"bc"]));
        assert_ne!(first, hash_framed(b"Monario/test/v2", &[b"ab", b"c"]));
    }

    #[test]
    fn empty_parts_are_distinct_from_an_empty_part() {
        assert_ne!(
            hash_framed(b"Monario/test/v1", &[]),
            hash_framed(b"Monario/test/v1", &[b""])
        );
    }
}
