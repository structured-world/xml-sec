//! From one generation of the lists to the next.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering;

use structured_asn1::memory::Work;

use super::authenticate::{self, Context, Signers, digest, names, own_pointer};
use super::{Authority, Refusal, Request, UpdateError};
use crate::format::Operation;
use crate::temporal::Instant;
use crate::trusted_list::{Freshness, Pointer, TrustedList};
use crate::xades::Xades;
use crate::{Detached, Error};

/// TS 119 612 Annex D.
pub(super) const LOTL_TYPE: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";
const NATIONAL_TYPE: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";
/// The territory of the LOTL.
const EU: &str = "EU";

/// Whether `pointer` leads to the machine-readable form of a list of this
/// type. The same list may be there for people too, as PDF.
pub(super) fn points_to(pointer: &Pointer, list_type: &str) -> bool {
    let media_type = pointer.media_type.as_deref().unwrap_or_default();
    pointer.list_type.as_deref() == Some(list_type)
        && media_type.eq_ignore_ascii_case("application/vnd.etsi.tsl+xml")
}

/// The one pointer of `lotl` to the list of `territory`.
fn national<'l>(lotl: &'l TrustedList, territory: &str) -> Option<&'l Pointer> {
    let mut pointers = lotl.pointers().iter().filter(|pointer| {
        pointer.territory.as_deref() == Some(territory) && points_to(pointer, NATIONAL_TYPE)
    });
    let found = pointers.next()?;
    pointers.next().is_none().then_some(found)
}

/// Require the type and territory a list has to have here, and a version whose
/// rules are known. TS 119 612 §5.3.1 raises it "when the rules for parsing
/// the TL" change; lists of version 5 are in the history.
fn expect(list: &TrustedList, list_type: &str, territory: &str) -> Result<(), UpdateError> {
    let reason = if !matches!(list.content.edition, 5 | 6) {
        Refusal::Version(list.content.edition)
    } else if list.list_type() != list_type || list.territory() != Some(territory) {
        Refusal::AnotherList
    } else {
        return Ok(());
    };
    Err(UpdateError::refused(list.location(), reason))
}

/// Require that `offered` may follow the list with the number `active` and the
/// digest `sha256` (TS 119 612 §5.3.2: the number grows with every release).
fn succeeds(offered: &TrustedList, active: u64, sha256: &[u8; 32]) -> Result<(), UpdateError> {
    let number = offered.sequence_number();
    let reason = match number.cmp(&active) {
        Ordering::Less => Refusal::Rollback {
            active,
            offered: number,
        },
        Ordering::Equal if offered.sha256() != sha256 => Refusal::Conflict,
        Ordering::Equal | Ordering::Greater => return Ok(()),
    };
    Err(UpdateError::refused(offered.location(), reason))
}

/// Whether `uri` is where a pivot is published: TS 119 615 PRO-4.1.4-04, "an
/// https scheme, an authority, and a non-empty path ending with the character
/// string ".xml"".
fn is_pivot(uri: &str) -> bool {
    after_https(uri).is_some_and(|rest| {
        let end = rest.find(['?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest[..end].split_once('/').unwrap_or_default();
        !authority.is_empty() && path.as_bytes().ends_with(b".xml")
    })
}

/// What follows the scheme of an `https` URI.
fn after_https(uri: &str) -> Option<&str> {
    const SCHEME: &str = "https://";
    let scheme = uri.get(..SCHEME.len())?;
    scheme
        .eq_ignore_ascii_case(SCHEME)
        .then(|| &uri[SCHEME.len()..])
}

/// A LOTL that was read and is not authenticated.
pub struct Lotl<'i> {
    context: Context<'i>,
    request: Request<'i>,
    list: Arc<TrustedList>,
    /// Positions of the pivots among its information URIs, the latest first.
    pivots: Vec<usize>,
}

impl<'i> Lotl<'i> {
    pub(super) fn open<W: Work>(
        format: &'i Xades,
        bytes: &[u8],
        request: Request<'i>,
        operation: &Operation<'_, W>,
    ) -> Result<Self, UpdateError> {
        let now = Instant::new(request.at, 0);
        let context = Context {
            format,
            utc: request.utc,
            now: now.ok_or(Error::Invalid("the time of the update is out of range"))?,
        };
        let authority = request.authority;
        let list = list_of_lists(context, (&authority.location, bytes), authority, operation)?;
        let refused = |reason| Err(UpdateError::refused(list.location(), reason));
        if list.freshness(context.now) == Freshness::Expired {
            return refused(Refusal::Expired);
        }
        let uris = &list.content.information_uris;
        let Some(end) = uris.iter().position(|uri| **uri == *authority.publication) else {
            return refused(Refusal::Publication(authority.publication.clone()));
        };
        // Other URIs before it are skipped: in a transition the newer
        // publication is named first (PRO-4.1.4-04).
        let mut pivots: Vec<usize> = Vec::new();
        for (position, uri) in uris[..end].iter().enumerate() {
            if !is_pivot(uri) {
                continue;
            }
            // Anyone can write a LOTL that names a pivot in every line.
            operation.work().charge_work(pivots.len() as u64)?;
            if !pivots.iter().any(|known| *uris[*known] == **uri) {
                pivots.push(position);
            }
        }
        Ok(Self {
            context,
            request,
            list,
            pivots,
        })
    }

    /// Where the publications are that [`Self::authenticate`] needs: the
    /// pivots, and the LOTL once more if it says it moved.
    pub fn needed(&self) -> impl Iterator<Item = &str> {
        self.pivots().chain(self.moved())
    }

    fn pivots(&self) -> impl Iterator<Item = &str> {
        let uris = &self.list.content.information_uris;
        self.pivots.iter().map(|position| &*uris[*position])
    }

    /// Its own location, if that is not where it was taken from.
    fn moved(&self) -> Option<&str> {
        let stated = &*own_pointer(&self.list.content)?.location;
        (*stated != *self.request.authority.location).then_some(stated)
    }

    /// Authenticate the LOTL by the publications it needs, each under its
    /// location (TS 119 615 §4.1).
    ///
    /// # Errors
    /// [`UpdateError`]
    pub fn authenticate<W: Work>(
        &self,
        publications: &[Detached<'_>],
        operation: &Operation<'_, W>,
    ) -> Result<Update<'i>, UpdateError> {
        operation.checkpoint()?;
        let work = operation.work();
        let supplied = |location: &str| -> Result<&[u8], UpdateError> {
            let mut named = publications.iter().filter(|each| each.name == location);
            let Some(first) = named.next() else {
                return Err(UpdateError::refused(location, Refusal::NotSupplied));
            };
            for other in named {
                work.charge_work(first.bytes.len() as u64)?;
                if other.bytes != first.bytes {
                    return Err(UpdateError::refused(location, Refusal::Conflict));
                }
            }
            Ok(first.bytes)
        };
        if let Some(location) = self.moved()
            && digest(self.context, supplied(location)?, work)? != *self.list.sha256()
        {
            return Err(UpdateError::refused(location, Refusal::Conflict));
        }
        let authority = self.request.authority;
        let mut pivots: Vec<Arc<TrustedList>> = Vec::with_capacity(self.pivots.len());
        for location in self.pivots() {
            let source = (location, supplied(location)?);
            pivots.push(list_of_lists(self.context, source, authority, operation)?);
        }
        // PRO-4.1.4-11 and -12: each is signed by someone the one before it
        // names, and the oldest by someone the Official Journal names.
        let mut newer = &self.list;
        for pivot in &pivots {
            let signers = own_pointer(&pivot.content).map(|own| &own.certificates);
            let signers = signers.into_iter().flatten().map(|each| &**each);
            if !names(signers, newer.signer(), work)? {
                return Err(unnamed(newer, pivot.location()));
            }
            newer = pivot;
        }
        if !names(&authority.certificates, newer.signer(), work)? {
            return Err(unnamed(newer, &authority.publication));
        }
        let (mut lists, mut accepted) = (Vec::new(), Vec::new());
        if let Some(previous) = self.request.previous {
            let active = &previous.lotl;
            succeeds(&self.list, active.sequence_number(), active.sha256())?;
            lists = still_named(&previous.lists, &self.list, work)?;
            accepted.clone_from(&previous.accepted);
        }
        for stored in self.request.accepted {
            accept(&mut accepted, stored.clone());
        }
        Ok(Update {
            context: self.context,
            generation: Generation {
                authority: authority.clone(),
                lotl: Arc::clone(&self.list),
                pivots,
                lists,
                accepted,
            },
        })
    }
}

fn unnamed(list: &TrustedList, by: &str) -> UpdateError {
    let by = String::from(by);
    UpdateError::refused(list.location(), Refusal::Signer { by })
}

/// Read a LOTL or a pivot, signed by one of those it names itself.
fn list_of_lists<W: Work>(
    context: Context<'_>,
    (location, bytes): (&str, &[u8]),
    authority: &Authority,
    operation: &Operation<'_, W>,
) -> Result<Arc<TrustedList>, UpdateError> {
    let sha256 = digest(context, bytes, operation.work())?;
    let known = &authority.certificates;
    let source = (location, bytes, sha256);
    let list = authenticate::publication(context, source, Signers::Own { known }, operation)?;
    expect(&list, LOTL_TYPE, EU)?;
    Ok(list)
}

/// Those of `lists` whose signer `lotl` names for their territory.
fn still_named<W: Work>(
    lists: &[Arc<TrustedList>],
    lotl: &TrustedList,
    work: &W,
) -> Result<Vec<Arc<TrustedList>>, UpdateError> {
    let mut named = Vec::with_capacity(lists.len());
    for list in lists {
        let Some(pointer) = national(lotl, list.territory().unwrap_or_default()) else {
            continue;
        };
        let signers = pointer.certificates.iter().map(|each| &**each);
        if names(signers, list.signer(), work)? {
            named.push(Arc::clone(list));
        }
    }
    Ok(named)
}

/// The newest national list that was accepted for a territory. It bounds what
/// may follow, also while the list itself is not in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The territory, as the LOTL writes it.
    pub territory: String,
    /// The number of the list.
    pub sequence_number: u64,
    /// The SHA-256 digest of its bytes.
    pub sha256: [u8; 32],
}

/// Record `newest`, unless a newer list of its territory is recorded.
fn accept(accepted: &mut Vec<Accepted>, newest: Accepted) {
    let mut known = accepted.iter_mut();
    match known.find(|known| known.territory == newest.territory) {
        Some(known) if known.sequence_number < newest.sequence_number => *known = newest,
        Some(_) => {}
        None => accepted.push(newest),
    }
}

/// An authenticated LOTL on the way to a generation.
pub struct Update<'i> {
    context: Context<'i>,
    generation: Generation,
}

impl Update<'_> {
    /// The national lists the LOTL points to. Each has its location.
    pub fn pointers(&self) -> impl Iterator<Item = &Pointer> {
        self.generation.pointers()
    }

    /// Admit the list of `territory` from the bytes published at its location
    /// (TS 119 615 §4.2).
    ///
    /// An expired one is admitted and [says so](TrustedList::freshness).
    ///
    /// # Errors
    /// [`UpdateError`]. The list this territory had stays.
    pub fn admit<W: Work>(
        &mut self,
        territory: &str,
        bytes: &[u8],
        operation: &Operation<'_, W>,
    ) -> Result<(), UpdateError> {
        operation.checkpoint()?;
        let Generation {
            lotl,
            lists,
            accepted,
            ..
        } = &mut self.generation;
        let Some(pointer) = national(lotl, territory) else {
            return Err(UpdateError::refused(territory, Refusal::NotListed));
        };
        let held = lists
            .iter_mut()
            .find(|list| list.territory() == Some(territory));
        let sha256 = digest(self.context, bytes, operation.work())?;
        if held.as_ref().is_some_and(|held| *held.sha256() == sha256) {
            return Ok(());
        }
        let signers = Signers::Named {
            certificates: &pointer.certificates,
            by: lotl.location(),
        };
        let source = (&*pointer.location, bytes, sha256);
        let list = authenticate::publication(self.context, source, signers, operation)?;
        expect(&list, NATIONAL_TYPE, territory)?;
        if let Some(newest) = accepted.iter().find(|each| each.territory == territory) {
            succeeds(&list, newest.sequence_number, &newest.sha256)?;
        }
        let newest = Accepted {
            territory: territory.into(),
            sequence_number: list.sequence_number(),
            sha256,
        };
        accept(accepted, newest);
        match held {
            Some(held) => *held = list,
            None => lists.push(list),
        }
        Ok(())
    }

    /// The new generation.
    #[must_use]
    pub fn finish(self) -> Generation {
        self.generation
    }
}

/// What a generation has for a territory the LOTL points to.
#[derive(Debug, Clone, Copy)]
pub enum Availability<'g> {
    /// An authentic list, which may be expired.
    Listed(&'g TrustedList),
    /// No list was ever accepted.
    Absent,
    /// A list was accepted before, and this generation has none whose signer
    /// the LOTL names.
    Unauthorized,
}

/// The authenticated lists, as of one update. It never changes: an application
/// replaces the one it uses, such as in an `Arc`, when the next is finished.
#[derive(Debug)]
pub struct Generation {
    authority: Authority,
    lotl: Arc<TrustedList>,
    pivots: Vec<Arc<TrustedList>>,
    /// National lists whose signers the LOTL names.
    lists: Vec<Arc<TrustedList>>,
    accepted: Vec<Accepted>,
}

impl Generation {
    /// The list of the trusted lists.
    #[must_use]
    pub fn lotl(&self) -> &TrustedList {
        &self.lotl
    }

    /// The pivots between it and the authority, the latest first.
    pub fn pivots(&self) -> impl Iterator<Item = &TrustedList> {
        self.pivots.iter().map(|pivot| &**pivot)
    }

    /// The national lists the LOTL points to, whether admitted or not.
    pub fn pointers(&self) -> impl Iterator<Item = &Pointer> {
        let pointers = self.lotl.pointers().iter();
        pointers.filter(|pointer| points_to(pointer, NATIONAL_TYPE))
    }

    /// The list of `territory`; `None` when the LOTL points to none.
    #[must_use]
    pub fn list(&self, territory: &str) -> Option<Availability<'_>> {
        national(&self.lotl, territory)?;
        let mut lists = self.lists.iter();
        if let Some(list) = lists.find(|list| list.territory() == Some(territory)) {
            return Some(Availability::Listed(list));
        }
        let mut accepted = self.accepted.iter();
        Some(if accepted.any(|each| each.territory == territory) {
            Availability::Unauthorized
        } else {
            Availability::Absent
        })
    }

    /// The newest list accepted for each territory up to this generation. An
    /// application stores them with the publications, for
    /// [`Request::accepted`].
    #[must_use]
    pub fn accepted(&self) -> &[Accepted] {
        &self.accepted
    }

    /// The authority to start the next update from (TS 119 615 PRO-4.1.4-16
    /// and -17). It follows a LOTL that moved, and a new publication in the
    /// Official Journal whose certificates a pivot of this chain names. An
    /// application keeps it in place of the one it used.
    #[must_use]
    pub fn next_authority(&self) -> Authority {
        let mut next = self.authority.clone();
        if let Some(own) = own_pointer(&self.lotl.content) {
            next.location = String::from(&*own.location);
        }
        if let Some((publication, Some(pivot))) = self.newer_publication() {
            let signers = own_pointer(&pivot.content).map(|own| &own.certificates);
            let signers = signers.into_iter().flatten();
            next.publication = String::from(publication);
            next.certificates = signers.map(|each| each.to_vec()).collect();
        }
        next
    }

    /// A newer publication in the Official Journal that the LOTL names and
    /// [`Self::next_authority`] does not follow, because no pivot of this
    /// chain names its certificates. People have to obtain them from there.
    #[must_use]
    pub fn unconfirmed_publication(&self) -> Option<&str> {
        match self.newer_publication()? {
            (publication, None) => Some(publication),
            (_, Some(_)) => None,
        }
    }

    /// The first publication the LOTL names, if it is another one than that of
    /// the authority, with the pivot that immediately follows it.
    fn newer_publication(&self) -> Option<(&str, Option<&TrustedList>)> {
        let uris = &self.lotl.content.information_uris;
        let first = uris
            .iter()
            .position(|uri| after_https(uri).is_some() && !is_pivot(uri))?;
        let publication = &*uris[first];
        if publication == self.authority.publication {
            return None;
        }
        let pivot = uris.get(first + 1).and_then(|uri| {
            let mut pivots = self.pivots();
            pivots.find(|pivot| pivot.location() == &**uri)
        });
        Some((publication, pivot))
    }
}

/// A generation is shared by every thread that validates.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Generation>();
};
