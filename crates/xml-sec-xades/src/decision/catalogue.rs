//! The original objects one decision may cite, each once, with every place
//! the document carries it.

use core::cmp::Ordering;

use super::chains::validity;
use crate::Error;
use structured_asn1::memory::{Memory, MemoryError, OwnedVec, SortError};
use structured_ltv::validation::long_term::{Object, Validity};
use structured_pkix::Certificate;
use xml_sec::document::NodeIdentity;

#[cfg(test)]
mod tests;

/// One encoded value and the element that carries it; none for what only the
/// caller supplies.
pub(super) struct Placed<'d, T> {
    pub(super) bytes: &'d [u8],
    pub(super) value: T,
    pub(super) place: Option<NodeIdentity>,
}

/// Values without repetition, in the order they were first met.
pub(super) struct Distinct<T> {
    pub(super) values: OwnedVec<T>,
    /// The position of a value among `values` and one element carrying it.
    pub(super) places: OwnedVec<(usize, NodeIdentity)>,
    /// For each value, whether the caller supplied it, whoever else did.
    pub(super) supplied: OwnedVec<bool>,
}

/// Sort `values` on their own account; `compare` pays for what it reads.
pub(super) fn sort<T>(
    values: &mut OwnedVec<T>,
    compare: impl FnMut(&T, &T) -> Result<Ordering, MemoryError>,
) -> Result<(), Error> {
    values
        .try_sort_unstable_by(compare)
        .map_err(|error| match error {
            SortError::Resource(cause) | SortError::Comparison(cause) => cause.into(),
        })
}

/// The order of two encodings, whose shorter length bounds the comparison.
fn compare(one: &[u8], other: &[u8], memory: &Memory) -> Result<Ordering, MemoryError> {
    let read = u64::try_from(one.len().min(other.len()));
    memory.charge_work(read.map_err(|_| MemoryError::WorkExceeded)?)?;
    Ok(one.cmp(other))
}

/// Whether two encodings are equal. Different lengths settle it unread.
pub(super) fn is_same(one: &[u8], other: &[u8], memory: &Memory) -> Result<bool, MemoryError> {
    memory.charge_work(1)?;
    Ok(one.len() == other.len() && compare(one, other, memory)?.is_eq())
}

/// The first position of `certificate` in `among`.
pub(super) fn position<'c, 'd: 'c>(
    certificate: &Certificate<'_>,
    among: impl IntoIterator<Item = &'c Certificate<'d>>,
    memory: &Memory,
) -> Result<Option<usize>, MemoryError> {
    for (index, other) in among.into_iter().enumerate() {
        if is_same(other.as_bytes(), certificate.as_bytes(), memory)? {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

/// `entries` with equal encodings joined: two objects for one certificate
/// would let a record cite the copy that no archive timestamp covers.
pub(super) fn distinct<T: Copy>(
    entries: &[Placed<'_, T>],
    memory: &Memory,
) -> Result<Distinct<T>, Error> {
    let mut order = memory.vector().into_owned();
    let mut first = memory.vector();
    order.try_reserve_exact(entries.len())?;
    first.try_reserve_exact(entries.len())?;
    for index in 0..entries.len() {
        order.try_push(index)?;
        first.try_push(index)?;
    }
    sort(&mut order, |one, other| {
        let order = compare(entries[*one].bytes, entries[*other].bytes, memory)?;
        Ok(order.then(one.cmp(other)))
    })?;
    let mut representative: Option<usize> = None;
    for index in order.iter().copied() {
        if let Some(known) = representative
            && compare(entries[known].bytes, entries[index].bytes, memory)?.is_eq()
        {
            first[index] = known;
        } else {
            representative = Some(index);
        }
    }
    let (mut values, mut places) = (memory.vector(), memory.vector());
    let mut supplied = memory.vector();
    let mut numbers = memory.vector();
    numbers.try_reserve_exact(entries.len())?;
    for (index, entry) in entries.iter().enumerate() {
        // The first of equal entries precedes the others in the order.
        let number = if first[index] == index {
            values.try_push(entry.value)?;
            supplied.try_push(false)?;
            values.len() - 1
        } else {
            numbers[first[index]]
        };
        numbers.try_push(number)?;
        match entry.place {
            Some(place) => places.try_push((number, place))?,
            None => supplied[number] = true,
        }
    }
    Ok(Distinct {
        values: values.into_owned(),
        places: places.into_owned(),
        supplied: supplied.into_owned(),
    })
}

/// The numbering of the long-term process: the signature value, its tokens,
/// the certificates, then the status sources.
pub(super) struct Catalogue<'d> {
    tokens: usize,
    certificates: &'d Distinct<&'d Certificate<'d>>,
    /// Positions among `certificates`, ordered by encoding.
    ordered: OwnedVec<usize>,
    lists: &'d OwnedVec<(usize, NodeIdentity)>,
    list_count: usize,
    responses: &'d OwnedVec<(usize, NodeIdentity)>,
    count: usize,
}

impl<'d> Catalogue<'d> {
    /// The signature value.
    pub(super) const VALUE: Object = Object(0);

    pub(super) fn new<L, R>(
        tokens: usize,
        certificates: &'d Distinct<&'d Certificate<'d>>,
        lists: &'d Distinct<L>,
        responses: &'d Distinct<R>,
        memory: &Memory,
    ) -> Result<Self, Error> {
        let values = &certificates.values;
        let mut ordered = memory.vector().into_owned();
        ordered.try_reserve_exact(values.len())?;
        for index in 0..values.len() {
            ordered.try_push(index)?;
        }
        sort(&mut ordered, |one, other| {
            compare(values[*one].as_bytes(), values[*other].as_bytes(), memory)
        })?;
        let list_count = lists.values.len();
        let count = [
            tokens,
            certificates.values.len(),
            list_count,
            responses.values.len(),
        ]
        .into_iter()
        .try_fold(1_usize, usize::checked_add)
        .ok_or(MemoryError::CapacityOverflow)?;
        Ok(Self {
            tokens,
            certificates,
            ordered,
            lists: &lists.places,
            list_count,
            responses: &responses.places,
            count,
        })
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn token(index: usize) -> Object {
        Object(1 + index)
    }

    fn certificate_object(&self, index: usize) -> Object {
        Object(1 + self.tokens + index)
    }

    /// The object of `certificate`, with its validity. Every certificate a
    /// chain or a status names came from the catalogue's own values.
    pub(super) fn certificate(
        &self,
        certificate: &Certificate<'_>,
        memory: &Memory,
    ) -> Result<Option<(Object, Validity)>, Error> {
        // Each step compares at most the whole encoding.
        let steps = u64::from(usize::BITS - self.ordered.len().leading_zeros());
        let read = u64::try_from(certificate.as_bytes().len())
            .ok()
            .and_then(|length| length.checked_mul(steps))
            .ok_or(MemoryError::WorkExceeded)?;
        memory.charge_work(read)?;
        let values = &self.certificates.values;
        let found = self
            .ordered
            .binary_search_by(|index| values[*index].as_bytes().cmp(certificate.as_bytes()));
        Ok(found.ok().map(|at| {
            let index = self.ordered[at];
            (self.certificate_object(index), validity(values[index]))
        }))
    }

    /// The object of a status source, numbered as the evidence numbers them:
    /// the lists, then the responses.
    pub(super) fn source(&self, index: usize) -> Object {
        Object(1 + self.tokens + self.certificates.values.len() + index)
    }

    /// Whether any status source exists.
    pub(super) fn has_sources(&self) -> bool {
        self.count > 1 + self.tokens + self.certificates.values.len()
    }

    /// Every certificate and status source with one element that carries it.
    /// An object the document carries more than once appears once for each.
    pub(super) fn places(&self) -> impl Iterator<Item = (Object, NodeIdentity)> + '_ {
        let certificates = self
            .certificates
            .places
            .iter()
            .map(|(index, place)| (self.certificate_object(*index), *place));
        let lists = self
            .lists
            .iter()
            .map(|(index, place)| (self.source(*index), *place));
        let responses = self
            .responses
            .iter()
            .map(|(index, place)| (self.source(self.list_count + *index), *place));
        certificates.chain(lists).chain(responses)
    }
}
