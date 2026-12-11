//! Independent permissions for the existing XML verification key sources.

/// A verification key source, not a claim that its key is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum KeySourceKind {
    /// Caller-supplied, pre-resolved verification key.
    PresetKey = 1,
    /// Key selected by document `KeyName`.
    KeyName = 2,
    /// Public key embedded in `KeyValue`; its child is read only when that
    /// child's kind (`RsaKeyValue`, ...) is permitted too.
    KeyValue = 4,
    /// Public key embedded in `DEREncodedKeyValue`.
    DerEncodedKeyValue = 8,
    /// Certificates and selectors embedded in `X509Data`.
    X509Data = 16,
    /// Bounded indirection through `KeyInfoReference`.
    KeyInfoReference = 32,
    /// Key material a `RetrievalMethod` names. Bit 64 is the skip flag.
    RetrievalMethod = 128,
    /// An `RSAKeyValue` inside `KeyValue`.
    RsaKeyValue = 256,
    /// A `DSAKeyValue` inside `KeyValue`.
    DsaKeyValue = 512,
    /// A `dsig11:ECKeyValue` inside `KeyValue`.
    EcKeyValue = 1024,
    /// An `xenc:DHKeyValue` inside `KeyValue`.
    DhKeyValue = 2048,
}

impl KeySourceKind {
    /// Every implemented source permission, in stable declaration order.
    pub const ALL: [Self; 11] = [
        Self::PresetKey,
        Self::KeyName,
        Self::KeyValue,
        Self::DerEncodedKeyValue,
        Self::X509Data,
        Self::KeyInfoReference,
        Self::RetrievalMethod,
        Self::RsaKeyValue,
        Self::DsaKeyValue,
        Self::EcKeyValue,
        Self::DhKeyValue,
    ];

    /// The key value kind of a `KeyValue` child element named `local_name`
    /// in `namespace`; `None` for a child no kind names.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::policy::KeySourceKind;
    ///
    /// assert_eq!(
    ///     KeySourceKind::key_value(Some("http://www.w3.org/2000/09/xmldsig#"), "RSAKeyValue"),
    ///     Some(KeySourceKind::RsaKeyValue)
    /// );
    /// assert_eq!(KeySourceKind::key_value(None, "RSAKeyValue"), None);
    /// ```
    #[must_use]
    pub fn key_value(namespace: Option<&str>, local_name: &str) -> Option<Self> {
        match (namespace, local_name) {
            (Some("http://www.w3.org/2000/09/xmldsig#"), "RSAKeyValue") => Some(Self::RsaKeyValue),
            (Some("http://www.w3.org/2000/09/xmldsig#"), "DSAKeyValue") => Some(Self::DsaKeyValue),
            (Some("http://www.w3.org/2009/xmldsig11#"), "ECKeyValue") => Some(Self::EcKeyValue),
            (Some("http://www.w3.org/2001/04/xmlenc#"), "DHKeyValue") => Some(Self::DhKeyValue),
            _ => None,
        }
    }
}

/// Permitted sources for XML verification keys, and whether a document's
/// source that is not permitted refuses the operation (the default) or is
/// skipped as if absent, as libxmlsec1 reads only the key data it enables;
/// path/key authorization is separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct KeySourcePolicy {
    bits: u16,
}

/// The bit of [`KeySourcePolicy`] that skips a source it does not permit.
const SKIP_DISABLED: u16 = 64;

impl KeySourcePolicy {
    /// Deny every key source.
    pub const NONE: Self = Self { bits: 0 };
    /// Permit every source, matching the default policy.
    pub const ALL: Self = Self {
        bits: KeySourceKind::PresetKey as u16
            | KeySourceKind::KeyName as u16
            | KeySourceKind::KeyValue as u16
            | KeySourceKind::DerEncodedKeyValue as u16
            | KeySourceKind::X509Data as u16
            | KeySourceKind::KeyInfoReference as u16
            | KeySourceKind::RetrievalMethod as u16
            | KeySourceKind::RsaKeyValue as u16
            | KeySourceKind::DsaKeyValue as u16
            | KeySourceKind::EcKeyValue as u16
            | KeySourceKind::DhKeyValue as u16,
    };

    /// Whether this snapshot permits the selected source.
    #[must_use]
    pub const fn contains(self, source: KeySourceKind) -> bool {
        self.bits & source as u16 != 0
    }

    /// Permit one source without changing other permissions.
    pub const fn insert(&mut self, source: KeySourceKind) {
        self.bits |= source as u16;
    }

    /// Deny one source without changing other permissions.
    pub const fn remove(&mut self, source: KeySourceKind) {
        self.bits &= !(source as u16);
    }

    /// Apply an explicitly supplied permission for one source.
    pub const fn set(&mut self, source: KeySourceKind, permitted: bool) {
        if permitted {
            self.insert(source);
        } else {
            self.remove(source);
        }
    }

    /// Whether a document's source this snapshot does not permit is skipped
    /// rather than refusing the operation.
    #[must_use]
    pub const fn skips_disabled(self) -> bool {
        self.bits & SKIP_DISABLED != 0
    }

    /// Skip a document's source this snapshot does not permit (`true`), or
    /// refuse the operation on it (`false`, the default).
    pub const fn set_skip_disabled(&mut self, skip: bool) {
        if skip {
            self.bits |= SKIP_DISABLED;
        } else {
            self.bits &= !SKIP_DISABLED;
        }
    }

    /// Whether a `RetrievalMethod` of `resource_type` is passed over before
    /// anything it names is read: it retrieves `X509Data` (or a raw X.509
    /// certificate), which this snapshot skips, as it passes over a direct
    /// `X509Data`.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::policy::{KeySourceKind, KeySourcePolicy};
    ///
    /// let mut sources = KeySourcePolicy::ALL;
    /// sources.remove(KeySourceKind::X509Data);
    /// let x509 = Some("http://www.w3.org/2000/09/xmldsig#X509Data");
    /// assert!(!sources.skips_retrieval(x509), "a refusing policy refuses it instead");
    /// sources.set_skip_disabled(true);
    /// assert!(sources.skips_retrieval(x509));
    /// assert!(!sources.skips_retrieval(Some("http://www.w3.org/2000/09/xmldsig#RSAKeyValue")));
    /// ```
    #[must_use]
    pub fn skips_retrieval(self, resource_type: Option<&str>) -> bool {
        let retrieves_x509 = matches!(
            resource_type,
            Some(
                "http://www.w3.org/2000/09/xmldsig#rawX509Certificate"
                    | "http://www.w3.org/2000/09/xmldsig#X509Data"
            )
        );
        retrieves_x509 && self.skips_disabled() && !self.contains(KeySourceKind::X509Data)
    }

    /// Retain only sources permitted by both snapshots; a source neither
    /// permits is skipped only when both skip it, refusing being stricter.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self {
            bits: self.bits & other.bits,
        }
    }
}

impl Default for KeySourcePolicy {
    fn default() -> Self {
        Self::ALL
    }
}

impl FromIterator<KeySourceKind> for KeySourcePolicy {
    fn from_iter<T: IntoIterator<Item = KeySourceKind>>(sources: T) -> Self {
        let mut policy = Self::NONE;
        for source in sources {
            policy.insert(source);
        }
        policy
    }
}

impl<const N: usize> From<[KeySourceKind; N]> for KeySourcePolicy {
    fn from(sources: [KeySourceKind; N]) -> Self {
        sources.into_iter().collect()
    }
}

#[cfg(test)]
mod tests;
