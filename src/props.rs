//! Volume Properties as the Agent collects them: a typed key-value set that leaves out what it
//! doesn't know. Key naming and units follow `docs/volume-properties.md` in the planning repo
//! (`partition.free_bytes`, `smart.temperature_c`, `nvme.media_errors_count`).

use std::collections::BTreeMap;

use findex_proto::v1::PropertyValue;
use findex_proto::v1::property_value::Kind;

/// A Volume's properties in key order. Setters skip empty text and unrepresentable numbers, so
/// a missing value is simply an absent key.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Props(BTreeMap<String, PropertyValue>);

impl Props {
    fn put(&mut self, key: &str, kind: Kind) {
        self.0
            .insert(key.to_owned(), PropertyValue { kind: Some(kind) });
    }

    /// Text, trimmed; nothing when empty.
    pub(crate) fn text(&mut self, key: &str, value: &str) {
        let v = value.trim().trim_matches('\0');
        if !v.is_empty() {
            self.put(key, Kind::Text(v.to_owned()));
        }
    }

    pub(crate) fn int(&mut self, key: &str, value: i64) {
        self.put(key, Kind::Int(value));
    }

    /// An unsigned count or size; nothing when it doesn't fit an i64.
    pub(crate) fn uint(&mut self, key: &str, value: u64) {
        if let Ok(v) = i64::try_from(value) {
            self.int(key, v);
        }
    }

    /// A measurement; nothing when it isn't finite.
    pub(crate) fn float(&mut self, key: &str, value: f64) {
        if value.is_finite() {
            self.put(key, Kind::Float(value));
        }
    }

    pub(crate) fn flag(&mut self, key: &str, value: bool) {
        self.put(key, Kind::Flag(value));
    }

    /// A point in time, Unix seconds (stored as ns). Keys end in `_at`.
    #[cfg(any(unix, test))]
    pub(crate) fn time_secs(&mut self, key: &str, secs: i64) {
        if let Some(ns) = secs.checked_mul(1_000_000_000) {
            self.put(key, Kind::TimeNs(ns));
        }
    }

    /// Whether `key` is set.
    pub(crate) fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// The text value of `key`, if it's text.
    pub(crate) fn get_text(&self, key: &str) -> Option<&str> {
        match self.0.get(key)?.kind.as_ref()? {
            Kind::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The integer value of `key`, if it's an integer.
    pub(crate) fn get_int(&self, key: &str) -> Option<i64> {
        match self.0.get(key)?.kind.as_ref()? {
            Kind::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The value of `key`, if any.
    pub(crate) fn get(&self, key: &str) -> Option<&Kind> {
        self.0.get(key)?.kind.as_ref()
    }

    /// The properties whose key starts with one of `prefixes`.
    pub(crate) fn subset(&self, prefixes: &[&str]) -> Self {
        let wanted = |k: &str| prefixes.iter().any(|p| k.starts_with(p));
        let kept = self.0.iter().filter(|(k, _)| wanted(k));
        Self(kept.map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// Adds every property of `other`, replacing equal keys.
    pub(crate) fn extend(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    pub(crate) fn time_ns(&mut self, key: &str, ns: i64) {
        self.put(key, Kind::TimeNs(ns));
    }

    /// The set for a `VolumeAnnounce`.
    pub(crate) fn into_map(self) -> BTreeMap<String, PropertyValue> {
        self.0
    }
}

/// A key segment from a free-form name: lowercase ASCII letters, digits and `_` only
/// (`Reallocated_Sector_Ct` → `reallocated_sector_ct`).
pub(crate) fn segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setters_skip_unknowns() {
        let mut p = Props::default();
        p.text("partition.label", "  ");
        p.uint("partition.total_bytes", u64::MAX);
        p.float("disk.temperature_c", f64::NAN);
        assert!(p.into_map().is_empty());
        let mut p = Props::default();
        p.text("partition.label", " Data\0");
        p.time_secs("fs.ext4.first_error_at", 2);
        assert_eq!(p.get_text("partition.label"), Some("Data"));
        assert_eq!(
            p.get("fs.ext4.first_error_at"),
            Some(&Kind::TimeNs(2_000_000_000))
        );
    }

    #[test]
    fn segments_are_lowercase_words() {
        assert_eq!(segment("Reallocated_Sector_Ct"), "reallocated_sector_ct");
        assert_eq!(
            segment("Power-Off Retract  Count"),
            "power_off_retract_count"
        );
        assert_eq!(segment("Unknown_SSD_Attribute"), "unknown_ssd_attribute");
    }
}
