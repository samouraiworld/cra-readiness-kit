//! Minimal zero-dependency Rust fixture crate for CRA Readiness Kit verification.

/// Deterministic addition helper with zero unsafe code or FFI boundaries.
pub fn safe_add(a: u64, b: u64) -> Option<u64> {
    a.checked_add(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_addition_prevents_overflow() {
        assert_eq!(safe_add(2, 3), Some(5));
        assert_eq!(safe_add(u64::MAX, 1), None);
    }
}
