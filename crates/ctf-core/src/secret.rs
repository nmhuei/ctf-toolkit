use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
pub struct SecretString {
    inner: Zeroizing<String>,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    pub fn expose_secret(&self) -> &str {
        self.inner.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for SecretString {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret_and_exposes_exact_value() {
        let secret = SecretString::new("session=super_secret_cookie_123");
        let debug_repr = format!("{secret:?}");
        assert_eq!(debug_repr, "<redacted>");
        assert!(!debug_repr.contains("super_secret"));
        assert_eq!(secret.expose_secret(), "session=super_secret_cookie_123");
        assert_eq!(secret.len(), 31);
        assert!(!secret.is_empty());
    }

    #[test]
    fn equality_and_empty_checks() {
        let a = SecretString::from("token-abc");
        let b = SecretString::from(String::from("token-abc"));
        let c = SecretString::from("token-abd");
        let d = SecretString::from("short");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);

        let empty = SecretString::default();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
    }
}
