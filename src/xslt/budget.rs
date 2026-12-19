use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};

use super::{Error, Result};

pub(crate) const ENTITY_EXPANSION_DEPTH_CEILING: usize = 256;
// This is an absolute parser safety ceiling, not a deployment policy default.
// Caller budgets may reject smaller documents at the compile/execution boundary.
pub(crate) const ENTITY_EXPANSION_BYTE_CEILING: usize = 16 * 1024 * 1024;
// Compilation still uses bounded native recursion while borrowing frontend nodes. This absolute
// process-safety ceiling only tightens caller policy until module and instruction traversal are
// represented entirely by explicit work stacks.
pub(crate) const COMPILE_RECURSION_DEPTH_CEILING: usize = 256;
// XInclude resolution currently retains one small native frame per nested acquired document.
// This absolute process-safety ceiling only tightens the caller's execution policy.
pub(crate) const XINCLUDE_RECURSION_DEPTH_CEILING: usize = 256;
// Global initialization, capture constructors, attribute-set expansion, and stylesheet-defined
// functions retain native Rust frames. This process-safety ceiling only tightens caller policy;
// iterative template depth is independent of the count of live native sequence frames.
pub(crate) const EXECUTION_RECURSION_DEPTH_CEILING: usize = 256;

/// Independently metered XSLT resource dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BudgetKind {
    StylesheetBytes,
    SourceBytes,
    SourceNodes,
    EntityReferences,
    EntityExpansionBytes,
    NamespaceScopeBytes,
    ImportedModules,
    ExternalDocuments,
    RecursionDepth,
    XPathEvaluations,
    XPathOperations,
    ExtensionOperations,
    PatternEvaluations,
    TemplateApplications,
    SortComparisons,
    KeyEntries,
    ResultNodes,
    SerializedBytes,
    Messages,
    OwnedBytes,
    /// XML text scanned by parser passes, one charge per pass over a text.
    ParseWorkBytes,
    /// Every kind of execution work together, against the caller's work ceiling.
    AggregateWork,
    /// `xml:base` values inherited into one resolution.
    XmlBaseComponents,
    /// Bytes processed by every `xml:base` resolution together.
    XmlBaseBytes,
}

/// Policy-neutral limits for resolving `xml:base` (XML Base section 4): the
/// values one resolution inherits, and the bytes every resolution of a run
/// processes together, counting each resolution's input and output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlBaseBudget {
    /// Maximum `xml:base` values inherited into one resolution.
    pub components: usize,
    /// Maximum bytes processed by every resolution together.
    pub bytes: usize,
}

impl XmlBaseBudget {
    /// No limit on either.
    pub const UNBOUNDED: Self = Self {
        components: usize::MAX,
        bytes: usize::MAX,
    };
}

/// Policy-neutral enforcement limits for parsing one caller-supplied XML document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseBudget {
    /// Maximum decoded XML bytes accepted for one document.
    pub source_bytes: usize,
    /// Maximum semantic nodes, including the synthetic document root.
    pub source_nodes: usize,
    /// Maximum element nesting depth.
    pub recursion_depth: usize,
    /// Maximum declared general and parameter entity-reference occurrences expanded.
    pub entity_references: usize,
    /// Maximum aggregate bytes materialized while expanding entities.
    pub entity_expansion_bytes: usize,
    /// Maximum peak bytes used to materialize inherited namespace scopes and their indexes.
    pub namespace_scope_bytes: usize,
    /// Maximum live bytes of the tree and parser staging, including namespace scopes.
    pub owned_bytes: usize,
    /// Maximum XML text scanned, one charge per parser pass.
    pub parse_work_bytes: usize,
    /// Limits on resolving the document's `xml:base` values.
    pub xml_base: XmlBaseBudget,
    /// Maximum parser work and `xml:base` bytes together, for a caller that
    /// pays both from one allowance.
    pub work_bytes: usize,
}

impl ParseBudget {
    /// Limits without a tree-size or parser-work ceiling; see [`Self::with_owned_bytes`],
    /// [`Self::with_parse_work_bytes`] and [`Self::with_work_bytes`].
    #[must_use]
    pub const fn new(
        source_bytes: usize,
        source_nodes: usize,
        recursion_depth: usize,
        entity_references: usize,
        entity_expansion_bytes: usize,
        namespace_scope_bytes: usize,
    ) -> Self {
        Self {
            source_bytes,
            source_nodes,
            recursion_depth,
            entity_references,
            entity_expansion_bytes,
            namespace_scope_bytes,
            owned_bytes: usize::MAX,
            parse_work_bytes: usize::MAX,
            xml_base: XmlBaseBudget::UNBOUNDED,
            work_bytes: usize::MAX,
        }
    }

    /// Bound parser work and `xml:base` bytes together.
    #[must_use]
    pub const fn with_work_bytes(mut self, work_bytes: usize) -> Self {
        self.work_bytes = work_bytes;
        self
    }

    /// Bound the document's `xml:base` resolution.
    #[must_use]
    pub const fn with_xml_base(mut self, xml_base: XmlBaseBudget) -> Self {
        self.xml_base = xml_base;
        self
    }

    /// Bound live tree and parser staging bytes.
    #[must_use]
    pub const fn with_owned_bytes(mut self, owned_bytes: usize) -> Self {
        self.owned_bytes = owned_bytes;
        self
    }

    /// Bound the XML text scanned by every parser pass together.
    #[must_use]
    pub const fn with_parse_work_bytes(mut self, parse_work_bytes: usize) -> Self {
        self.parse_work_bytes = parse_work_bytes;
        self
    }

    pub(crate) const UNBOUNDED: Self = Self::new(
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
    );
}

/// Policy-neutral immutable enforcement limits for compiling a stylesheet graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileBudget {
    pub stylesheet_bytes: usize,
    pub imported_modules: usize,
    pub recursion_depth: usize,
    pub owned_bytes: usize,
    /// Maximum stylesheet text scanned, one charge per parser pass.
    pub parse_work_bytes: usize,
    /// Limits on resolving the `xml:base` values of the stylesheet's documents.
    pub xml_base: XmlBaseBudget,
    /// Maximum parser work and `xml:base` bytes together, for a caller that
    /// pays both from one allowance.
    pub work_bytes: usize,
}

impl CompileBudget {
    /// Limits without a parser-work ceiling; see [`Self::with_parse_work_bytes`]
    /// and [`Self::with_work_bytes`].
    #[must_use]
    pub const fn new(
        stylesheet_bytes: usize,
        imported_modules: usize,
        recursion_depth: usize,
        owned_bytes: usize,
    ) -> Self {
        Self {
            stylesheet_bytes,
            imported_modules,
            recursion_depth,
            owned_bytes,
            parse_work_bytes: usize::MAX,
            xml_base: XmlBaseBudget::UNBOUNDED,
            work_bytes: usize::MAX,
        }
    }

    /// Bound parser work and `xml:base` bytes together.
    #[must_use]
    pub const fn with_work_bytes(mut self, work_bytes: usize) -> Self {
        self.work_bytes = work_bytes;
        self
    }

    /// Bound the `xml:base` resolution of the stylesheet's documents.
    #[must_use]
    pub const fn with_xml_base(mut self, xml_base: XmlBaseBudget) -> Self {
        self.xml_base = xml_base;
        self
    }

    /// Bound the stylesheet text scanned by every parser pass together.
    #[must_use]
    pub const fn with_parse_work_bytes(mut self, parse_work_bytes: usize) -> Self {
        self.parse_work_bytes = parse_work_bytes;
        self
    }
}

/// The outcome of a budgeted operation and what it consumed, reported whether
/// it succeeded or failed, so a caller sharing one allowance across operations
/// can debit failed work too.
#[derive(Debug)]
pub struct Reported<T, U> {
    pub outcome: Result<T>,
    pub usage: U,
}

/// Parser work one compilation or parse admitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseUsage {
    /// Text bytes charged, one charge per parser pass.
    pub parse_work_bytes: usize,
    /// Bytes processed resolving `xml:base` values.
    pub xml_base_bytes: usize,
}

/// A parser-work meter: each pass is charged before it scans. It also meters
/// the `xml:base` resolution of the documents it parses, and both together
/// against one work ceiling.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParseWork {
    limit: usize,
    used: usize,
    xml_base: XmlBaseBudget,
    xml_base_used: usize,
    work: usize,
}

impl ParseWork {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            xml_base: XmlBaseBudget::UNBOUNDED,
            xml_base_used: 0,
            work: usize::MAX,
        }
    }

    /// The meter a parse or compile `budget` sets.
    pub(crate) const fn of(parse_work_bytes: usize, xml_base: XmlBaseBudget, work: usize) -> Self {
        let mut meter = Self::new(parse_work_bytes).with_xml_base(xml_base);
        meter.work = work;
        meter
    }

    /// Bound the `xml:base` resolution of what this meter parses.
    pub(crate) const fn with_xml_base(mut self, xml_base: XmlBaseBudget) -> Self {
        self.xml_base = xml_base;
        self
    }

    /// What the work ceiling still admits of parsing and `xml:base` together.
    const fn work_remaining(&self) -> usize {
        // Each charge kept the sum within the ceiling.
        self.work - (self.used + self.xml_base_used)
    }

    /// The `xml:base` limits still admissible: the components of one
    /// resolution, and what remains of the bytes and of the work ceiling.
    pub(crate) const fn xml_base_remaining(&self) -> XmlBaseBudget {
        let bytes = self.xml_base.bytes - self.xml_base_used;
        let work = self.work_remaining();
        XmlBaseBudget {
            components: self.xml_base.components,
            bytes: if work < bytes { work } else { bytes },
        }
    }

    /// Admits `bytes` more of either kind under the work ceiling.
    fn admit_work(&self, bytes: usize) -> Result<()> {
        let actual = (self.used + self.xml_base_used)
            .checked_add(bytes)
            .ok_or(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: self.work,
                actual: usize::MAX,
            })?;
        ensure(BudgetKind::AggregateWork, self.work, actual)
    }

    /// Resolve `reference` against `base` (RFC 3986 section 5), the
    /// resolution inheriting `components` `xml:base` values in all, charging
    /// its input and output bytes before they are processed and kept.
    pub(crate) fn resolve_xml_base(
        &mut self,
        base: Option<&str>,
        reference: &str,
        components: usize,
    ) -> Result<String> {
        self.resolve_xml_base_within(base, reference, components, usize::MAX)
    }

    /// [`Self::resolve_xml_base`] spending at most `most` more bytes: a
    /// resolution past them is refused as past the limit they leave.
    pub(crate) fn resolve_xml_base_within(
        &mut self,
        base: Option<&str>,
        reference: &str,
        components: usize,
        most: usize,
    ) -> Result<String> {
        ensure(
            BudgetKind::XmlBaseComponents,
            self.xml_base.components,
            components,
        )?;
        // An offer past the largest count is past the limit, which holds.
        let limit = self
            .xml_base_used
            .saturating_add(most)
            .min(self.xml_base.bytes);
        let input = base
            .map_or(0, str::len)
            .checked_add(reference.len())
            .and_then(|bytes| bytes.checked_add(1))
            .unwrap_or(usize::MAX);
        // The resolution's length is known only once it is built: host
        // normalization and percent-encoding decide it as they go. It is
        // built only when what is left holds the bytes it reads and the most
        // it can write (`resolved_uri_bound`), so the limits and the work
        // ceiling are never passed while it is built; a refusal here took no
        // work, and spends none. It is then charged the bytes it read and
        // those it wrote.
        let most_written =
            super::resolver::resolved_uri_bound(base, reference).unwrap_or(usize::MAX);
        // Both sizes describe strings held in memory, so their sum stops at
        // the largest count only where every finite limit already refuses it.
        self.admit_xml_base_to(input.saturating_add(most_written), limit)?;
        self.charge_xml_base_to(input, limit)?;
        let mut resolved = super::resolver::resolve_uri_reference(base, reference);
        // Host normalization can still lengthen a short host (an IPv4 number,
        // an IDNA label) past the bound; such a result was built all the same,
        // so its refusal spends what the limits had left.
        if let Err(refused) = self.charge_xml_base_to(resolved.len(), limit) {
            self.spend_xml_base_room(resolved.len(), limit);
            return Err(refused);
        }
        // Dot-segment removal and serialization build in storage sized for
        // their input; a caller keeps and charges the URI at its length. It
        // moves to storage of that length through a fallible reservation, so
        // an allocator that refuses the move fails the resolution instead of
        // aborting as a refused shrink would.
        if resolved.capacity() > resolved.len() {
            let mut exact = String::new();
            exact.try_reserve_exact(resolved.len()).map_err(|error| {
                Error::Dynamic(format!("failed to reserve resolved URI storage: {error}"))
            })?;
            exact.push_str(&resolved);
            resolved = exact;
        }
        Ok(resolved)
    }

    /// Spends up to `bytes` of `xml:base` work past its admission, as much
    /// as `limit` and the work ceiling still hold.
    fn spend_xml_base_room(&mut self, bytes: usize, limit: usize) {
        // Each charge kept the count within the limit.
        let room = (limit - self.xml_base_used.min(limit)).min(self.work_remaining());
        self.xml_base_used += bytes.min(room);
    }

    /// The count of an `xml:base` value refining a URI resolved from
    /// `inherited` values, under a component `limit`. A caller may hand in any
    /// inherited count; one that cannot grow is past every limit and is
    /// refused as that limit.
    pub(crate) fn refined_xml_base_components(inherited: usize, limit: usize) -> Result<usize> {
        inherited.checked_add(1).ok_or(Error::Budget {
            kind: BudgetKind::XmlBaseComponents,
            limit,
            actual: usize::MAX,
        })
    }

    fn charge_xml_base(&mut self, bytes: usize) -> Result<()> {
        self.charge_xml_base_to(bytes, self.xml_base.bytes)
    }

    /// Charges `bytes` of `xml:base` resolution within `limit`, at most the
    /// XML Base limit.
    fn charge_xml_base_to(&mut self, bytes: usize, limit: usize) -> Result<()> {
        self.xml_base_used = self.admit_xml_base_to(bytes, limit)?;
        Ok(())
    }

    /// The `xml:base` count after `bytes` more within `limit` and the work
    /// ceiling, without charging them; refused as the limit they pass.
    fn admit_xml_base_to(&self, bytes: usize, limit: usize) -> Result<usize> {
        let actual = self.xml_base_used.checked_add(bytes).ok_or(Error::Budget {
            kind: BudgetKind::XmlBaseBytes,
            limit,
            actual: usize::MAX,
        })?;
        ensure(BudgetKind::XmlBaseBytes, limit, actual)?;
        self.admit_work(bytes)?;
        Ok(actual)
    }

    pub(crate) fn charge(&mut self, bytes: usize) -> Result<()> {
        let actual = self.used.checked_add(bytes).ok_or(Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            limit: self.limit,
            actual: usize::MAX,
        })?;
        ensure(BudgetKind::ParseWorkBytes, self.limit, actual)?;
        self.admit_work(bytes)?;
        self.used = actual;
        Ok(())
    }

    pub(crate) const fn usage(&self) -> ParseUsage {
        ParseUsage {
            parse_work_bytes: self.used,
            xml_base_bytes: self.xml_base_used,
        }
    }

    /// The refusal of `bytes` more parser work past what is left, named by
    /// the limit that left less: the work ceiling when it binds before the
    /// parser limit, so a pass stopped at the ceiling's window names it.
    pub(crate) fn refusal_past_remaining(&self, bytes: usize) -> Error {
        // The refusal names a count past its limit; one past the largest
        // value names that value, which is past every limit too.
        if self.work_remaining() < self.limit - self.used {
            return Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: self.work,
                actual: (self.used + self.xml_base_used).saturating_add(bytes),
            };
        }
        Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            limit: self.limit,
            actual: self.used.saturating_add(bytes),
        }
    }

    /// What the limit and the work ceiling still admit; a charge never passes either.
    pub(crate) const fn remaining(&self) -> usize {
        let parse = self.limit - self.used;
        let work = self.work_remaining();
        if work < parse { work } else { parse }
    }

    /// Charges a pass that ran within what this counter offered it
    /// ([`Self::remaining`] at the time): its reported work, and a refusal
    /// for passing the offered remainder as this counter's own refusal.
    pub(crate) fn charge_reported<T>(&mut self, reported: Reported<T, ParseUsage>) -> Result<T> {
        let offered = self.remaining();
        // Whichever of the parser limit and the work ceiling left less set
        // the offer; charges take from both alike, so it stays the one.
        let offered_by_work = self.work_remaining() < self.limit - self.used;
        let offered_xml_base = self.xml_base_remaining().bytes;
        self.charge(reported.usage.parse_work_bytes)?;
        self.charge_xml_base(reported.usage.xml_base_bytes)?;
        match reported.outcome {
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                actual,
                ..
            }) if actual > offered => {
                // What the check needed past the offer is past the limit that
                // set it, which refuses it.
                let needed = self.remaining() + (actual - offered);
                if offered_by_work {
                    self.admit_work(needed).and(Err(Error::Budget {
                        kind: BudgetKind::AggregateWork,
                        limit: self.work,
                        actual: usize::MAX,
                    }))
                } else {
                    self.charge(needed).and(Err(Error::Budget {
                        kind: BudgetKind::ParseWorkBytes,
                        limit: self.limit,
                        actual: usize::MAX,
                    }))
                }
            }
            Err(Error::Budget {
                kind: BudgetKind::XmlBaseBytes,
                actual,
                ..
            }) if actual > offered_xml_base => self
                .charge_xml_base(self.xml_base_remaining().bytes + (actual - offered_xml_base))
                .and(Err(Error::Budget {
                    kind: BudgetKind::XmlBaseBytes,
                    limit: self.xml_base.bytes,
                    actual: usize::MAX,
                })),
            outcome => outcome,
        }
    }
}

/// Policy-neutral immutable enforcement limits shared by one transformation execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionBudget {
    pub source_bytes: usize,
    pub external_documents: usize,
    pub recursion_depth: usize,
    pub xpath_evaluations: usize,
    /// Maximum primitive traversal, predicate, comparison, and node-set insertion operations.
    pub xpath_operations: usize,
    /// Internal work performed by extension functions after one `XPath` call is dispatched.
    pub extension_operations: usize,
    pub pattern_evaluations: usize,
    pub template_applications: usize,
    pub sort_comparisons: usize,
    pub key_entries: usize,
    pub result_nodes: usize,
    pub serialized_bytes: usize,
    pub messages: usize,
    pub owned_bytes: usize,
}

/// Work admitted by one execution, whether it succeeded or failed.
///
/// Each counter is the amount the corresponding [`ExecutionBudget`] limit admitted, never more
/// than that limit, so a caller sharing one allowance across executions can pass the remainder
/// as the next budget.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecutionUsage {
    pub external_documents: usize,
    pub xpath_evaluations: usize,
    pub xpath_operations: usize,
    pub extension_operations: usize,
    pub pattern_evaluations: usize,
    pub template_applications: usize,
    pub sort_comparisons: usize,
    pub key_entries: usize,
    pub result_nodes: usize,
    pub serialized_bytes: usize,
    pub messages: usize,
    /// XML text scanned by parser passes over loaded documents, one charge
    /// per pass, of the environment's parse-work bound.
    pub parse_work_bytes: usize,
    /// Bytes processed resolving `xml:base` values of loaded documents and of
    /// the result tree, of the environment's XML Base bound.
    pub xml_base_bytes: usize,
}

/// The work one compilation ([`ParseUsage`]) or execution
/// ([`ExecutionUsage`]) admitted, recorded when a panic from the caller's
/// resolver unwinds it, for a caller that catches the panic and goes on
/// spending the allowance it drew on. A run that returns reports its work
/// instead and records nothing here. A recorder serves one run at a time:
/// one that another run holds, or that already holds a record, is refused
/// before the run does any work.
#[derive(Debug)]
pub struct UnwoundUsage<T> {
    record: std::sync::OnceLock<T>,
    /// Set while a run holds the recorder.
    held: std::sync::atomic::AtomicBool,
}

impl<T> Default for UnwoundUsage<T> {
    fn default() -> Self {
        Self {
            record: std::sync::OnceLock::new(),
            held: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// A run's hold on an [`UnwoundUsage`], released when the run ends.
pub(crate) struct HeldRecorder<'a, T>(&'a UnwoundUsage<T>);

impl<T> Drop for HeldRecorder<'_, T> {
    fn drop(&mut self) {
        self.0
            .held
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl<T: Copy> HeldRecorder<'_, T> {
    /// Records `usage` of the run that unwound.
    pub(crate) fn record(&self, usage: T) {
        // The hold admits one run, which records at most once.
        self.0.record.get_or_init(|| usage);
    }
}

impl<T: Copy> UnwoundUsage<T> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The work the run admitted before it unwound; `None` while no run
    /// recording here has unwound.
    #[must_use]
    pub fn get(&self) -> Option<T> {
        self.record.get().copied()
    }

    /// Holds the recorder for one run; refused while another run holds it
    /// or once it holds a record.
    pub(crate) fn hold(&self) -> Result<HeldRecorder<'_, T>> {
        let refused = || {
            Error::Dynamic(
                "the unwound-usage recorder is held by another run or holds its work".into(),
            )
        };
        self.held
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::Acquire,
                std::sync::atomic::Ordering::Relaxed,
            )
            .map_err(|_| refused())?;
        let held = HeldRecorder(self);
        if self.record.get().is_some() {
            return Err(refused());
        }
        Ok(held)
    }
}

/// Where a run's meter leaves its admitted work when it is dropped, read
/// only when the run unwound.
pub(crate) type DroppedUsage = std::sync::Arc<std::sync::OnceLock<ExecutionUsage>>;

#[derive(Debug)]
pub(crate) struct Meter {
    limits: ExecutionBudget,
    /// Where the admitted work is left when the meter is dropped.
    dropped: Option<DroppedUsage>,
    xpath_evaluations: usize,
    xpath_operations: usize,
    extension_operations: usize,
    pattern_evaluations: usize,
    template_applications: usize,
    sort_comparisons: usize,
    key_entries: usize,
    result_nodes: usize,
    serialized_bytes: usize,
    messages: usize,
    owned_bytes: usize,
    external_documents: usize,
    work: usize,
    work_ceiling: usize,
    parse_work: ParseWork,
}

impl BudgetKind {
    /// Whether the kind counts toward an execution's aggregate work ceiling.
    #[must_use]
    pub const fn is_execution_work(self) -> bool {
        self.is_charged_work() || matches!(self, Self::ParseWorkBytes | Self::XmlBaseBytes)
    }

    /// The execution work [`Meter::charge`] takes; parsing and `xml:base`
    /// resolution reach the ceiling through their own reports instead.
    const fn is_charged_work(self) -> bool {
        matches!(
            self,
            Self::XPathEvaluations
                | Self::XPathOperations
                | Self::ExtensionOperations
                | Self::PatternEvaluations
                | Self::TemplateApplications
                | Self::SortComparisons
                | Self::KeyEntries
                | Self::ResultNodes
                | Self::Messages
                | Self::SerializedBytes
        )
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        // A resolver's panic skips the report a returning execution makes;
        // the run that owns the slot reads it only when it unwound.
        if let Some(dropped) = &self.dropped {
            dropped.get_or_init(|| self.admitted_work());
        }
    }
}

impl Meter {
    pub(crate) fn new(limits: ExecutionBudget, source_bytes: usize) -> Result<Self> {
        ensure(BudgetKind::SourceBytes, limits.source_bytes, source_bytes)?;
        ensure(BudgetKind::OwnedBytes, limits.owned_bytes, source_bytes)?;
        Ok(Self {
            limits,
            dropped: None,
            xpath_evaluations: 0,
            xpath_operations: 0,
            extension_operations: 0,
            pattern_evaluations: 0,
            template_applications: 0,
            sort_comparisons: 0,
            key_entries: 0,
            result_nodes: 0,
            serialized_bytes: 0,
            messages: 0,
            owned_bytes: source_bytes,
            external_documents: 0,
            work: 0,
            work_ceiling: usize::MAX,
            parse_work: ParseWork::new(usize::MAX),
        })
    }

    /// Leave the admitted work in `dropped` when the meter is dropped.
    pub(crate) fn with_dropped(mut self, dropped: Option<DroppedUsage>) -> Self {
        self.dropped = dropped;
        self
    }

    /// Bound every kind of [`BudgetKind::is_execution_work`] together.
    pub(crate) const fn with_work_ceiling(mut self, ceiling: usize) -> Self {
        self.work_ceiling = ceiling;
        self
    }

    /// Bound the parser passes over loaded documents to `bytes` of text.
    pub(crate) const fn with_parse_work(mut self, bytes: usize) -> Self {
        self.parse_work = ParseWork::new(bytes).with_xml_base(self.parse_work.xml_base);
        self
    }

    /// Bound the execution's `xml:base` resolution, of loaded documents and of
    /// the result tree.
    pub(crate) const fn with_xml_base(mut self, xml_base: XmlBaseBudget) -> Self {
        self.parse_work = self.parse_work.with_xml_base(xml_base);
        self
    }

    /// Parser work still admissible for a document the execution loads: what
    /// both its parse-work bound and the ceiling over all its work admit, as
    /// the caller pays for parsing from the same remainder as for executing.
    pub(crate) const fn parse_work_remaining(&self) -> usize {
        let parse = self.parse_work.remaining();
        let aggregate = self.work_remaining();
        if parse < aggregate { parse } else { aggregate }
    }

    /// The `xml:base` limits still admissible to the execution, its bytes
    /// within the ceiling over all its work too.
    pub(crate) const fn xml_base_remaining(&self) -> XmlBaseBudget {
        let mut remaining = self.parse_work.xml_base_remaining();
        let aggregate = self.work_remaining();
        if aggregate < remaining.bytes {
            remaining.bytes = aggregate;
        }
        remaining
    }

    /// [`ParseWork::resolve_xml_base`] for the execution: its work is also
    /// work under the ceiling, so it spends at most what the ceiling leaves,
    /// and a refusal past that is the ceiling's when the ceiling set it.
    pub(crate) fn resolve_xml_base(
        &mut self,
        base: Option<&str>,
        reference: &str,
        components: usize,
    ) -> Result<String> {
        let left = self.work_remaining();
        let ceiling_set_it = left < self.parse_work.xml_base_remaining().bytes;
        let before = self.parse_work.usage().xml_base_bytes;
        let resolved = self
            .parse_work
            .resolve_xml_base_within(base, reference, components, left);
        // Within what the ceiling left, whether or not it failed.
        self.work += self.parse_work.usage().xml_base_bytes - before;
        match resolved {
            Err(Error::Budget {
                kind: BudgetKind::XmlBaseBytes,
                actual,
                ..
            }) if ceiling_set_it => Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: self.work_ceiling,
                // A diagnostic: what the XML Base count reached past the
                // remainder, on top of the work spent before it.
                actual: (self.work_ceiling - left).saturating_add(actual - before),
            }),
            resolved => resolved,
        }
    }

    /// [`ParseWork::charge_reported`] for a pass over a loaded document that
    /// ran within [`Self::parse_work_remaining`]: its work is also work under
    /// the ceiling, and a refusal past the offer is the ceiling's when the
    /// ceiling set it.
    pub(crate) fn charge_reported_parse_work<T>(
        &mut self,
        reported: Reported<T, ParseUsage>,
    ) -> Result<T> {
        let offered = self.parse_work_remaining();
        let ceiling_set_it = self.work_remaining() < self.parse_work.remaining();
        // The pass's xml:base was offered the smaller of the XML Base and the
        // ceiling's remainders too.
        let offered_xml_base = self.xml_base_remaining().bytes;
        let ceiling_set_xml_base =
            self.work_remaining() < self.parse_work.xml_base_remaining().bytes;
        let before = self.parse_work.usage();
        let Reported { outcome, usage } = reported;
        // A count's refusal names its own kind only; as the ceiling's, the
        // other kind the pass spent under the same ceiling joins it. A
        // diagnostic, capped at the largest total it can name.
        let ceilings = match &outcome {
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                actual,
                ..
            }) if ceiling_set_it && *actual > offered => {
                Some(actual.saturating_add(usage.xml_base_bytes))
            }
            Err(Error::Budget {
                kind: BudgetKind::XmlBaseBytes,
                actual,
                ..
            }) if ceiling_set_xml_base && *actual > offered_xml_base => {
                Some(actual.saturating_add(usage.parse_work_bytes))
            }
            // The pass was offered what the ceiling leaves as the bound of
            // its parsing and xml:base together, which it passed.
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                actual,
                ..
            }) => Some(*actual),
            _ => None,
        };
        let (outcome, past_every_count) = if let Some(actual) = ceilings {
            let refused = Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: self.work_ceiling,
                // A diagnostic: all spent before the pass and all the pass
                // needed, capped at the largest total it can name.
                actual: self.work.saturating_add(actual),
            };
            let charged = self.parse_work.charge_reported(Reported {
                outcome: Ok(()),
                usage,
            });
            let past = is_sum_refusal(&charged);
            (charged.and(Err(refused)), past)
        } else {
            // A pass's own refusal is never the sum's: that one went to the
            // ceiling above.
            let charged = self.parse_work.charge_reported(Reported { outcome, usage });
            let past = is_sum_refusal(&charged);
            (charged, past)
        };
        // The pass's parsing and its xml:base resolution are both work under
        // the ceiling. A pass offered what the ceiling leaves as its own work
        // bound keeps them together within it; one offered only the separate
        // remainders can pass it together, which refuses the pass with the
        // ceiling spent.
        let after = self.parse_work.usage();
        // Each part is held only to its own limit, so their sum can pass the
        // largest count: that pass is past any ceiling too.
        let spent = (after.parse_work_bytes - before.parse_work_bytes)
            .checked_add(after.xml_base_bytes - before.xml_base_bytes)
            .filter(|_| !past_every_count);
        if let Some(total) = spent
            .and_then(|spent| self.work.checked_add(spent))
            .filter(|total| *total <= self.work_ceiling)
        {
            self.work = total;
            return outcome;
        }
        let refused = Error::Budget {
            kind: BudgetKind::AggregateWork,
            limit: self.work_ceiling,
            // A diagnostic: all spent before and all the pass took, capped at
            // the largest total it can name.
            actual: spent.map_or(usize::MAX, |spent| self.work.saturating_add(spent)),
        };
        self.work = self.work_ceiling;
        if past_every_count {
            return Err(refused);
        }
        outcome.and(Err(refused))
    }

    /// Work the ceiling still admits, across every kind it bounds.
    pub(crate) const fn work_remaining(&self) -> usize {
        // Every admitted total stayed within the ceiling.
        self.work_ceiling - self.work
    }

    /// The ceiling over every kind of execution work together.
    pub(crate) const fn work_ceiling(&self) -> usize {
        self.work_ceiling
    }

    /// The aggregate work total after `amount` more, if the ceiling admits it.
    fn admit_work(&self, kind: BudgetKind, amount: usize) -> Result<usize> {
        if !kind.is_charged_work() {
            return Ok(self.work);
        }
        let actual = self.work.checked_add(amount).ok_or(Error::Budget {
            kind: BudgetKind::AggregateWork,
            limit: self.work_ceiling,
            actual: usize::MAX,
        })?;
        ensure(BudgetKind::AggregateWork, self.work_ceiling, actual)?;
        Ok(actual)
    }

    pub(crate) fn recursion(&self, depth: usize) -> Result<()> {
        ensure(
            BudgetKind::RecursionDepth,
            self.limits.recursion_depth,
            depth,
        )
    }

    pub(crate) fn recursion_with_ceiling(&self, depth: usize, ceiling: usize) -> Result<()> {
        ensure(
            BudgetKind::RecursionDepth,
            self.limits.recursion_depth.min(ceiling),
            depth,
        )
    }

    pub(crate) fn charge(&mut self, kind: BudgetKind, amount: usize) -> Result<()> {
        let work = self.admit_work(kind, amount)?;
        let (used, limit) = match kind {
            BudgetKind::ExternalDocuments => {
                (&mut self.external_documents, self.limits.external_documents)
            }
            BudgetKind::XPathEvaluations => {
                (&mut self.xpath_evaluations, self.limits.xpath_evaluations)
            }
            BudgetKind::XPathOperations => {
                (&mut self.xpath_operations, self.limits.xpath_operations)
            }
            BudgetKind::ExtensionOperations => (
                &mut self.extension_operations,
                self.limits.extension_operations,
            ),
            BudgetKind::PatternEvaluations => (
                &mut self.pattern_evaluations,
                self.limits.pattern_evaluations,
            ),
            BudgetKind::TemplateApplications => (
                &mut self.template_applications,
                self.limits.template_applications,
            ),
            BudgetKind::SortComparisons => {
                (&mut self.sort_comparisons, self.limits.sort_comparisons)
            }
            BudgetKind::KeyEntries => (&mut self.key_entries, self.limits.key_entries),
            BudgetKind::ResultNodes => (&mut self.result_nodes, self.limits.result_nodes),
            BudgetKind::SerializedBytes => {
                (&mut self.serialized_bytes, self.limits.serialized_bytes)
            }
            BudgetKind::Messages => (&mut self.messages, self.limits.messages),
            BudgetKind::OwnedBytes => (&mut self.owned_bytes, self.limits.owned_bytes),
            other => {
                return Err(Error::Dynamic(format!(
                    "{other:?} cannot be charged during execution"
                )));
            }
        };
        let Some(actual) = used.checked_add(amount) else {
            *used = usize::MAX;
            return Err(Error::Budget {
                kind,
                limit,
                actual: usize::MAX,
            });
        };
        ensure(kind, limit, actual)?;
        *used = actual;
        self.work = work;
        Ok(())
    }

    pub(crate) fn check_additional(&self, kind: BudgetKind, amount: usize) -> Result<()> {
        self.admit_work(kind, amount)?;
        let (used, limit) = self.usage(kind)?;
        ensure(kind, limit, used.saturating_add(amount))
    }

    #[expect(
        clippy::expect_used,
        reason = "a caller releases only owned bytes it charged before, which the count holds"
    )]
    pub(crate) fn release_owned_bytes(&mut self, amount: usize) {
        self.owned_bytes = self
            .owned_bytes
            .checked_sub(amount)
            .expect("released owned-byte reservation was previously charged");
    }

    pub(crate) fn usage(&self, kind: BudgetKind) -> Result<(usize, usize)> {
        match kind {
            BudgetKind::ExternalDocuments => {
                Ok((self.external_documents, self.limits.external_documents))
            }
            BudgetKind::XPathEvaluations => {
                Ok((self.xpath_evaluations, self.limits.xpath_evaluations))
            }
            BudgetKind::XPathOperations => {
                Ok((self.xpath_operations, self.limits.xpath_operations))
            }
            BudgetKind::ExtensionOperations => {
                Ok((self.extension_operations, self.limits.extension_operations))
            }
            BudgetKind::PatternEvaluations => {
                Ok((self.pattern_evaluations, self.limits.pattern_evaluations))
            }
            BudgetKind::TemplateApplications => Ok((
                self.template_applications,
                self.limits.template_applications,
            )),
            BudgetKind::SortComparisons => {
                Ok((self.sort_comparisons, self.limits.sort_comparisons))
            }
            BudgetKind::KeyEntries => Ok((self.key_entries, self.limits.key_entries)),
            BudgetKind::ResultNodes => Ok((self.result_nodes, self.limits.result_nodes)),
            BudgetKind::SerializedBytes => {
                Ok((self.serialized_bytes, self.limits.serialized_bytes))
            }
            BudgetKind::Messages => Ok((self.messages, self.limits.messages)),
            BudgetKind::OwnedBytes => Ok((self.owned_bytes, self.limits.owned_bytes)),
            other => Err(Error::Dynamic(format!(
                "{other:?} cannot be checked during execution"
            ))),
        }
    }

    pub(crate) const fn admitted_work(&self) -> ExecutionUsage {
        // A counter exceeds its limit only after an overflowing charge poisons it; that
        // refusal admitted the whole limit and nothing beyond it.
        const fn admitted(used: usize, limit: usize) -> usize {
            if used > limit { limit } else { used }
        }
        let limits = &self.limits;
        ExecutionUsage {
            external_documents: admitted(self.external_documents, limits.external_documents),
            xpath_evaluations: admitted(self.xpath_evaluations, limits.xpath_evaluations),
            xpath_operations: admitted(self.xpath_operations, limits.xpath_operations),
            extension_operations: admitted(self.extension_operations, limits.extension_operations),
            pattern_evaluations: admitted(self.pattern_evaluations, limits.pattern_evaluations),
            template_applications: admitted(
                self.template_applications,
                limits.template_applications,
            ),
            sort_comparisons: admitted(self.sort_comparisons, limits.sort_comparisons),
            key_entries: admitted(self.key_entries, limits.key_entries),
            result_nodes: admitted(self.result_nodes, limits.result_nodes),
            serialized_bytes: admitted(self.serialized_bytes, limits.serialized_bytes),
            messages: admitted(self.messages, limits.messages),
            parse_work_bytes: self.parse_work.usage().parse_work_bytes,
            xml_base_bytes: self.parse_work.usage().xml_base_bytes,
        }
    }

    pub(crate) fn remaining_owned_bytes(&self) -> usize {
        self.limits.owned_bytes.saturating_sub(self.owned_bytes)
    }

    pub(crate) const fn recursion_limit(&self) -> usize {
        self.limits.recursion_depth
    }
}

#[expect(
    clippy::expect_used,
    reason = "the vector's old capacity was charged to the caller's reservation when it grew"
)]
pub(crate) fn reserve_temporary_vec_slot<T>(
    items: &mut Vec<T>,
    meter: &mut Meter,
    reserved_owned_bytes: &mut usize,
) -> Result<()> {
    if std::mem::size_of::<T>() == 0 || items.len() < items.capacity() {
        return Ok(());
    }
    let old_capacity = items.capacity();
    let requested_slots = old_capacity.max(4);
    let target_capacity = old_capacity.saturating_add(requested_slots);
    let requested_bytes = target_capacity.saturating_mul(std::mem::size_of::<T>());
    meter.charge(BudgetKind::OwnedBytes, requested_bytes)?;
    let mut replacement = Vec::new();
    if let Err(error) = replacement.try_reserve_exact(target_capacity) {
        meter.release_owned_bytes(requested_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve temporary execution storage: {error}"
        )));
    }
    let actual_bytes = replacement
        .capacity()
        .saturating_mul(std::mem::size_of::<T>());
    reconcile_replacement_growth(meter, requested_bytes, actual_bytes)?;

    replacement.append(items);
    std::mem::swap(items, &mut replacement);
    let old_bytes = replacement
        .capacity()
        .saturating_mul(std::mem::size_of::<T>());
    *reserved_owned_bytes = reserved_owned_bytes
        .checked_sub(old_bytes)
        .expect("temporary vector capacity was previously charged")
        .saturating_add(actual_bytes);
    meter.release_owned_bytes(old_bytes);
    Ok(())
}

pub(crate) fn append_metered_string(
    current: &mut String,
    suffix: &str,
    meter: &mut Meter,
) -> Result<()> {
    reserve_metered_string(current, suffix.len(), meter)?;
    current.push_str(suffix);
    Ok(())
}

pub(crate) fn reserve_metered_string(
    current: &mut String,
    additional: usize,
    meter: &mut Meter,
) -> Result<()> {
    let required = current
        .len()
        .checked_add(additional)
        .filter(|length| isize::try_from(*length).is_ok())
        .ok_or_else(|| Error::Dynamic("text value is too large".into()))?;
    if required <= current.capacity() {
        return Ok(());
    }

    meter.check_additional(BudgetKind::OwnedBytes, required)?;
    debug_assert!(isize::try_from(current.capacity()).is_ok());
    let target_capacity = (current.capacity() * 2)
        .max(required)
        .min(isize::MAX as usize)
        .min(meter.remaining_owned_bytes());
    meter.charge(BudgetKind::OwnedBytes, target_capacity)?;
    let mut replacement = String::new();
    if let Err(error) = replacement.try_reserve_exact(target_capacity) {
        meter.release_owned_bytes(target_capacity);
        return Err(Error::Dynamic(format!(
            "failed to reserve metered text storage: {error}"
        )));
    }
    let actual_capacity = replacement.capacity();
    reconcile_replacement_growth(meter, target_capacity, actual_capacity)?;
    replacement.push_str(current);
    let old_capacity = current.capacity();
    *current = replacement;
    meter.release_owned_bytes(old_capacity);
    Ok(())
}

pub(crate) fn reconcile_replacement_growth(
    meter: &mut Meter,
    requested_bytes: usize,
    actual_bytes: usize,
) -> Result<()> {
    if actual_bytes < requested_bytes {
        meter.release_owned_bytes(requested_bytes - actual_bytes);
    } else if actual_bytes > requested_bytes {
        let shortfall = actual_bytes - requested_bytes;
        if let Err(error) = meter.check_additional(BudgetKind::OwnedBytes, shortfall) {
            meter.release_owned_bytes(requested_bytes);
            return Err(error);
        }
        let charged_before_shortfall = meter.owned_bytes;
        if let Err(error) = meter.charge(BudgetKind::OwnedBytes, shortfall) {
            meter.owned_bytes = charged_before_shortfall;
            meter.release_owned_bytes(requested_bytes);
            return Err(error);
        }
    }
    Ok(())
}

pub(crate) fn retained_hash_storage<T>(capacity: usize) -> usize {
    capacity
        .saturating_mul(std::mem::size_of::<T>())
        .saturating_mul(2)
}

#[expect(
    clippy::expect_used,
    reason = "the set's old capacity was charged to the caller's reservation when it grew"
)]
pub(crate) fn reserve_retained_hash_set_slot<T, S>(
    items: &mut HashSet<T, S>,
    meter: &mut Meter,
    reserved_owned_bytes: &mut usize,
) -> Result<()>
where
    T: Eq + Hash,
    S: BuildHasher + Clone,
{
    if items.len() < items.capacity() {
        return Ok(());
    }
    let old_capacity = items.capacity();
    let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
    let requested_bytes = retained_hash_storage::<T>(target_capacity);
    meter.charge(BudgetKind::OwnedBytes, requested_bytes)?;
    let mut replacement = HashSet::with_hasher(items.hasher().clone());
    if let Err(error) = replacement.try_reserve(target_capacity) {
        meter.release_owned_bytes(requested_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve retained hash-set storage: {error}"
        )));
    }
    let actual_bytes = retained_hash_storage::<T>(replacement.capacity());
    reconcile_replacement_growth(meter, requested_bytes, actual_bytes)?;
    replacement.extend(items.drain());
    std::mem::swap(items, &mut replacement);
    let old_bytes = retained_hash_storage::<T>(replacement.capacity());
    *reserved_owned_bytes = reserved_owned_bytes
        .checked_sub(old_bytes)
        .expect("retained hash-set capacity was previously charged")
        .saturating_add(actual_bytes);
    meter.release_owned_bytes(old_bytes);
    Ok(())
}

/// Grow retained vector storage through the same peak-allocation gate as temporary vectors.
pub(crate) fn reserve_retained_vec_slot<T>(items: &mut Vec<T>, meter: &mut Meter) -> Result<()> {
    let mut reserved_owned_bytes = items.capacity().saturating_mul(std::mem::size_of::<T>());
    reserve_temporary_vec_slot(items, meter, &mut reserved_owned_bytes)
}

#[expect(
    clippy::expect_used,
    reason = "the map's old capacity was charged to the caller's reservation when it grew"
)]
pub(crate) fn reserve_retained_hash_map_slot<K, V, S>(
    items: &mut HashMap<K, V, S>,
    meter: &mut Meter,
    reserved_owned_bytes: &mut usize,
) -> Result<()>
where
    K: Eq + Hash,
    S: BuildHasher + Clone,
{
    if items.len() < items.capacity() {
        return Ok(());
    }
    let old_capacity = items.capacity();
    let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
    let requested_bytes = retained_hash_storage::<(K, V)>(target_capacity);
    meter.charge(BudgetKind::OwnedBytes, requested_bytes)?;
    let mut replacement = HashMap::with_hasher(items.hasher().clone());
    if let Err(error) = replacement.try_reserve(target_capacity) {
        meter.release_owned_bytes(requested_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve retained hash-map storage: {error}"
        )));
    }
    let actual_bytes = retained_hash_storage::<(K, V)>(replacement.capacity());
    reconcile_replacement_growth(meter, requested_bytes, actual_bytes)?;
    replacement.extend(items.drain());
    std::mem::swap(items, &mut replacement);
    let old_bytes = retained_hash_storage::<(K, V)>(replacement.capacity());
    *reserved_owned_bytes = reserved_owned_bytes
        .checked_sub(old_bytes)
        .expect("retained hash-map capacity was previously charged")
        .saturating_add(actual_bytes);
    meter.release_owned_bytes(old_bytes);
    Ok(())
}

/// Whether a charge to the execution's parse meter, which bounds no sum of
/// its own, was refused for its parts passing the largest count together.
const fn is_sum_refusal<T>(charged: &Result<T>) -> bool {
    matches!(
        charged,
        Err(Error::Budget {
            kind: BudgetKind::AggregateWork,
            ..
        })
    )
}

pub(crate) fn ensure(kind: BudgetKind, limit: usize, actual: usize) -> Result<()> {
    if actual > limit {
        return Err(Error::Budget {
            kind,
            limit,
            actual,
        });
    }
    Ok(())
}

#[cfg(all(test, not(feature = "embedded")))]
mod tests;
