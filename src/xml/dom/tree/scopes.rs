//! The namespace bindings in scope of every element, each declared one held
//! once.
//!
//! A scope is a list of runs of bindings. An element without declarations has
//! its parent's scope; one with declarations has a scope of its own that shares
//! every run it does not change, so it takes room for what it declares and not
//! for all it inherits.

use super::{ParseError, Storage, Values};

/// Bindings in one run. A scope repeats a reference per run and copies the
/// runs it changes, so this is about the root of the most bindings in scope.
const RUN: usize = 32;

pub(in crate::xml::dom) struct NamespaceData<S: Storage> {
    pub(in crate::xml::dom) prefix: Option<S::Text>,
    pub(in crate::xml::dom) uri: S::SharedText,
}

impl<S: Storage> core::fmt::Debug for NamespaceData<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceData")
            .field("prefix", &self.prefix)
            .field("uri", &self.uri)
            .finish()
    }
}

/// One scope: `len` bindings in the runs listed from `runs`, all but the last
/// of them full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::xml::dom) struct NamespaceSet {
    runs: u32,
    len: u32,
}

impl NamespaceSet {
    /// No bindings.
    pub(in crate::xml::dom) const EMPTY: Self = Self { runs: 0, len: 0 };

    pub(super) fn len(self) -> usize {
        self.len as usize
    }
}

/// A scope that still takes declarations.
pub(in crate::xml::dom) struct OpenScope {
    set: NamespaceSet,
    /// The scope of the parent; a binding replaced in `set` keeps its place.
    inherited: NamespaceSet,
    /// Runs that start here or later belong to this scope alone.
    own: usize,
}

/// The scopes of one document.
pub(super) struct NamespaceScopes<S: Storage> {
    /// Every declared binding, in document order.
    bindings: S::Values<NamespaceData<S>>,
    /// The runs, as places in `bindings`.
    entries: S::Values<u32>,
    /// The runs of each scope, as places in `entries`.
    runs: S::Values<u32>,
    storage: S,
}

/// A place in one of the tables. They grow with the nodes and the length of
/// the document; one too large to address is refused like too many nodes.
fn place(index: usize) -> Result<u32, ParseError> {
    u32::try_from(index).map_err(|_| ParseError::NodesLimitReached)
}

impl<S: Storage> NamespaceScopes<S> {
    pub(super) fn new(storage: S) -> Result<Self, ParseError> {
        Ok(Self {
            bindings: storage.values(0)?,
            entries: storage.values(0)?,
            runs: storage.values(0)?,
            storage,
        })
    }

    /// The URIs of all declared bindings, repeats included.
    pub(super) fn uris(&self) -> impl Iterator<Item = &str> {
        self.bindings.iter().map(|binding| &*binding.uri)
    }

    /// Starts a scope that holds what `inherited` holds.
    pub(super) fn open(&mut self, inherited: NamespaceSet) -> Result<OpenScope, ParseError> {
        let runs = place(self.runs.len())?;
        let first = inherited.runs as usize;
        for run in first..first + inherited.len().div_ceil(RUN) {
            self.storage.charge(1)?;
            let start = self.runs[run];
            self.runs.push(start)?;
        }
        Ok(OpenScope {
            set: NamespaceSet {
                runs,
                len: inherited.len,
            },
            inherited,
            own: self.entries.len(),
        })
    }

    /// Binds `prefix` in `scope`, the last one opened, in place of the binding
    /// it inherited. A start tag declares a prefix once (XML 1.0 section 3.1,
    /// Unique Att Spec), so its earlier declarations are not searched.
    pub(super) fn declare(
        &mut self,
        scope: &mut OpenScope,
        prefix: Option<S::Text>,
        uri: S::SharedText,
    ) -> Result<(), ParseError> {
        let mut inherited = None;
        for (index, binding) in self.bindings(scope.inherited).enumerate() {
            self.storage
                .charge(1 + prefix.as_deref().map_or(0, str::len))?;
            if binding.prefix.as_deref() == prefix.as_deref() {
                inherited = Some(index);
                break;
            }
        }
        let binding = place(self.bindings.len())?;
        self.bindings.push(NamespaceData { prefix, uri })?;
        if let Some(index) = inherited {
            let run = scope.set.runs as usize + index / RUN;
            if (self.runs[run] as usize) < scope.own {
                let length = RUN.min(scope.set.len() - index / RUN * RUN);
                self.copy_run(run, length)?;
            }
            let start = self.runs[run] as usize;
            self.entries[start + index % RUN] = binding;
            return Ok(());
        }
        let used = scope.set.len() % RUN;
        if used == 0 {
            let start = place(self.entries.len())?;
            self.runs.push(start)?;
        } else {
            // No scope reads a shared run past its own bindings, so the run
            // at the end of the table takes another one.
            let last = scope.set.runs as usize + scope.set.len() / RUN;
            if self.runs[last] as usize + used != self.entries.len() {
                self.copy_run(last, used)?;
            }
        }
        self.entries.push(binding)?;
        scope.set.len = place(scope.set.len() + 1)?;
        Ok(())
    }

    /// Gives the scope that lists `run` its own copy of the first `length`
    /// bindings of it, at the end of the table.
    fn copy_run(&mut self, run: usize, length: usize) -> Result<(), ParseError> {
        let start = self.runs[run] as usize;
        let mut copy = [0; RUN];
        copy[..length].copy_from_slice(&self.entries[start..start + length]);
        self.runs[run] = place(self.entries.len())?;
        self.storage.charge(length)?;
        self.entries.extend_copy(&copy[..length])
    }

    pub(super) fn bindings(&self, set: NamespaceSet) -> Bindings<'_, S> {
        let runs = set.runs as usize;
        Bindings {
            scopes: self,
            runs: self.runs[runs..runs + set.len().div_ceil(RUN)].iter(),
            run: [].iter(),
            later: set.len(),
        }
    }
}

impl OpenScope {
    pub(super) fn set(self) -> NamespaceSet {
        self.set
    }
}

/// The bindings of one scope, inherited ones first.
pub(in crate::xml::dom) struct Bindings<'a, S: Storage> {
    scopes: &'a NamespaceScopes<S>,
    /// The runs after the current one, and how many bindings they hold.
    runs: core::slice::Iter<'a, u32>,
    later: usize,
    /// What is left of the current run.
    run: core::slice::Iter<'a, u32>,
}

impl<S: Storage> Bindings<'_, S> {
    /// Moves on to the next run.
    fn next_run(&mut self) -> Option<()> {
        let start = *self.runs.next()? as usize;
        let length = RUN.min(self.later);
        self.later -= length;
        self.run = self.scopes.entries[start..start + length].iter();
        Some(())
    }
}

impl<'a, S: Storage> Iterator for Bindings<'a, S> {
    type Item = &'a NamespaceData<S>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(&binding) = self.run.next() {
                return Some(&self.scopes.bindings[binding as usize]);
            }
            self.next_run()?;
        }
    }

    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        let Some(after) = n.checked_sub(self.run.len()) else {
            let &binding = self.run.nth(n)?;
            return Some(&self.scopes.bindings[binding as usize]);
        };
        self.run = [].iter();
        if after >= self.later {
            self.runs = [].iter();
            self.later = 0;
            return None;
        }
        if let Some(skipped) = (after / RUN).checked_sub(1) {
            self.runs.nth(skipped);
            self.later -= (skipped + 1) * RUN;
        }
        self.next_run()?;
        let &binding = self.run.nth(after % RUN)?;
        Some(&self.scopes.bindings[binding as usize])
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.run.len() + self.later;
        (left, Some(left))
    }
}

impl<S: Storage> ExactSizeIterator for Bindings<'_, S> {}
