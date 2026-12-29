//! What the document arena and `XPath` node-sets need of the content-keyed
//! tables beyond [`Map`] and [`Set`] themselves.

use crate::collections::{Key, Map, Set};

#[cfg(not(feature = "std"))]
pub(crate) use alloc::collections::{btree_map as map, btree_set as set};
#[cfg(feature = "std")]
pub(crate) use std::collections::{hash_map as map, hash_set as set};

/// Entries a table holds storage for: allocated slots of a hash table, stored
/// entries of a tree. A traversal visits that many, so it is charged for them.
pub(crate) trait EntryCapacity {
    fn entry_capacity(&self) -> usize;
}

impl<K: Key, V> EntryCapacity for Map<K, V> {
    fn entry_capacity(&self) -> usize {
        #[cfg(feature = "std")]
        let entries = self.capacity();
        #[cfg(not(feature = "std"))]
        let entries = self.len();
        entries
    }
}

impl<T: Key> EntryCapacity for Set<T> {
    fn entry_capacity(&self) -> usize {
        #[cfg(feature = "std")]
        let entries = self.capacity();
        #[cfg(not(feature = "std"))]
        let entries = self.len();
        entries
    }
}
