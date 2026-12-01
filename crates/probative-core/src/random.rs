//! Randomness from the operating system.
//!
//! Probative runs on Linux and macOS only, where `/dev/urandom` is the
//! kernel's cryptographically secure generator and never blocks once the
//! system has booted. Reading it directly avoids a dependency.

use std::io::Read;

/// Fills `N` bytes from the operating system's secure random generator.
pub fn os_random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// A uniformly distributed value in `range`, from [`os_random`].
pub fn random_in(range: std::ops::RangeInclusive<u8>) -> std::io::Result<u8> {
    let (low, high) = (*range.start(), *range.end());
    if low > high {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty range",
        ));
    }
    let span = u16::from(high - low) + 1;
    // Rejection sampling: drop the values that would bias the remainder.
    let limit = 256 - (256 % span);
    loop {
        let [byte] = os_random::<1>()?;
        if u16::from(byte) < limit {
            // `byte % span` is below `span`, which is at most 256.
            return Ok(low + u8::try_from(u16::from(byte) % span).unwrap_or(0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_differ() {
        let a = os_random::<32>().unwrap();
        let b = os_random::<32>().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn random_values_stay_in_range_and_cover_it() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..2000 {
            let value = random_in(80..=125).unwrap();
            assert!((80..=125).contains(&value));
            seen.insert(value);
        }
        assert_eq!(seen.len(), 46);
        assert_eq!(random_in(7..=7).unwrap(), 7);
        assert_eq!(random_in(0..=255).map(|_| ()).ok(), Some(()));
        #[allow(clippy::reversed_empty_ranges)]
        let empty = 9..=8;
        assert!(random_in(empty).is_err());
    }
}
