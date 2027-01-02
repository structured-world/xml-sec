//! An application that keeps the EU lists of trusted lists in files, with the
//! signature SDK as its only dependency. Its argument is the directory of the
//! publications, which stands for the network.
//!
//! It stores the bytes of every publication by digest, and one index of the
//! generation in use. Replacing the index is a rename, so a process that stops
//! at any point leaves the former generation or the new one.

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use structured_signature::eu::{
    Authority, Availability, Generation, Importer, Refusal, Request, UpdateError,
};
use structured_signature::format::Operation;
use structured_signature::{
    Detached, Memory, MemoryAccount, PolicyProfile, RustCryptoProvider, Utc,
};

type Outcome<T> = Result<T, Box<dyn Error>>;

/// After the issue of the lists, before their next update.
const AT: i64 = 1_800_000_000;

/// The publications, as a transport would deliver them.
struct Network(PathBuf);

impl Network {
    fn fetch(&self, location: &str) -> Outcome<Vec<u8>> {
        let name = match location {
            "https://AA.example/list" => "aa-1.xml",
            "https://BB.example/list" => "bb-1.xml",
            _ => location.rsplit('/').next().unwrap_or_default(),
        };
        Ok(std::fs::read(self.0.join(name))?)
    }
}

/// Everything a generation is rebuilt from.
struct Kept {
    at: i64,
    authority: Authority,
    lotl: Vec<u8>,
    /// Pivots, by their location.
    publications: Vec<(String, Vec<u8>)>,
    /// National lists, by their territory.
    lists: Vec<(String, Vec<u8>)>,
}

fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().map(|byte| format!("{byte:02x}"));
    digits.collect()
}

fn unhex(text: &str) -> Outcome<Vec<u8>> {
    let digits = (0..text.len()).step_by(2);
    let bytes = digits.map(|at| Ok(u8::from_str_radix(&text[at..at + 2], 16)?));
    bytes.collect()
}

struct Store(PathBuf);

impl Store {
    fn object(&self, digest: &str) -> PathBuf {
        self.0.join(digest)
    }

    /// Make `kept`, which `generation` was built from, the one in use.
    fn replace(&self, kept: &Kept, generation: &Generation) -> Outcome<()> {
        let authority = &kept.authority;
        let mut index = format!(
            "at {}\npublication {}\nlocation {}\n",
            kept.at, authority.publication, authority.location
        );
        for certificate in &authority.certificates {
            writeln!(index, "certificate {}", hex(certificate))?;
        }
        let digest = hex(generation.lotl().sha256());
        std::fs::write(self.object(&digest), &kept.lotl)?;
        writeln!(index, "lotl {digest}")?;
        for (pivot, (location, bytes)) in generation.pivots().zip(&kept.publications) {
            let digest = hex(pivot.sha256());
            std::fs::write(self.object(&digest), bytes)?;
            writeln!(index, "pivot {digest} {location}")?;
        }
        for (territory, bytes) in &kept.lists {
            let Some(Availability::Listed(list)) = generation.list(territory) else {
                continue;
            };
            let digest = hex(list.sha256());
            std::fs::write(self.object(&digest), bytes)?;
            writeln!(index, "list {digest} {territory}")?;
        }
        std::fs::write(self.0.join("index.new"), index)?;
        std::fs::rename(self.0.join("index.new"), self.0.join("index"))?;
        Ok(())
    }

    fn load(&self) -> Outcome<Kept> {
        let mut kept = Kept {
            at: 0,
            authority: Authority {
                publication: String::new(),
                location: String::new(),
                certificates: Vec::new(),
            },
            lotl: Vec::new(),
            publications: Vec::new(),
            lists: Vec::new(),
        };
        for line in std::fs::read_to_string(self.0.join("index"))?.lines() {
            let (kind, value) = line.split_once(' ').ok_or("an index line")?;
            let (digest, name) = value.split_once(' ').unwrap_or((value, ""));
            match kind {
                "at" => kept.at = value.parse()?,
                "publication" => kept.authority.publication = value.into(),
                "location" => kept.authority.location = value.into(),
                "certificate" => kept.authority.certificates.push(unhex(value)?),
                "lotl" => kept.lotl = std::fs::read(self.object(digest))?,
                "pivot" => kept
                    .publications
                    .push((name.into(), std::fs::read(self.object(digest))?)),
                "list" => kept
                    .lists
                    .push((name.into(), std::fs::read(self.object(digest))?)),
                _ => return Err("an unknown index line".into()),
            }
        }
        Ok(kept)
    }
}

struct Application {
    importer: Importer,
    utc: Utc,
    network: Network,
    store: Store,
}

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 26, 1 << 31)))
}

impl Application {
    /// The generation in the store, authenticated again.
    fn restore(&self) -> Outcome<(Kept, Generation)> {
        let kept = self.store.load()?;
        let account = account();
        let operation = Operation::new(&account, None);
        let request = Request {
            authority: &kept.authority,
            at: kept.at,
            utc: &self.utc,
            previous: None,
        };
        let publications: Vec<_> = kept
            .publications
            .iter()
            .map(|(name, bytes)| Detached { name, bytes })
            .collect();
        let lotl = self.importer.open(&kept.lotl, request, &operation)?;
        let mut update = lotl.authenticate(&publications, &operation)?;
        for (territory, bytes) in &kept.lists {
            update.admit(territory, bytes, &operation)?;
        }
        let generation = update.finish();
        Ok((kept, generation))
    }

    /// Build the next generation from what the network has, `lotl` standing
    /// for what it has at the location of the LOTL, and the lists of
    /// `territories`.
    fn refresh(
        &self,
        lotl: &str,
        territories: &[&str],
        active: Option<(&Kept, &Generation)>,
        first: &Authority,
    ) -> Outcome<(Kept, Generation)> {
        let next = active.map(|(_, generation)| generation.next_authority());
        let mut kept = Kept {
            at: AT,
            authority: next.unwrap_or_else(|| first.clone()),
            lotl: self.network.fetch(lotl)?,
            publications: Vec::new(),
            // What stays accepted stays stored.
            lists: active.map_or_else(Vec::new, |(kept, _)| kept.lists.clone()),
        };
        let account = account();
        let operation = Operation::new(&account, None);
        let request = Request {
            authority: &kept.authority,
            at: kept.at,
            utc: &self.utc,
            previous: active.map(|(_, generation)| generation),
        };
        let opened = self.importer.open(&kept.lotl, request, &operation)?;
        for location in opened.needed() {
            let bytes = self.network.fetch(location)?;
            kept.publications.push((location.into(), bytes));
        }
        let publications: Vec<_> = kept
            .publications
            .iter()
            .map(|(name, bytes)| Detached { name, bytes })
            .collect();
        let mut update = opened.authenticate(&publications, &operation)?;
        let wanted: Vec<_> = update
            .pointers()
            .filter_map(|pointer| Some((pointer.territory.as_deref()?, &*pointer.location)))
            .filter(|(territory, _)| territories.contains(territory))
            .map(|(territory, location)| (territory.to_owned(), location.to_owned()))
            .collect();
        for (territory, location) in wanted {
            let bytes = self.network.fetch(&location)?;
            update.admit(&territory, &bytes, &operation)?;
            kept.lists.retain(|(known, _)| *known != territory);
            kept.lists.push((territory, bytes));
        }
        let generation = update.finish();
        Ok((kept, generation))
    }
}

fn main() -> Outcome<()> {
    let directory = std::env::args().nth(1).ok_or("the directory")?;
    let directory = Path::new(&directory);
    let store = std::env::current_dir()?.join("store");
    std::fs::create_dir_all(&store)?;
    let application = Application {
        importer: Importer::new(RustCryptoProvider, PolicyProfile::Xades)?,
        utc: Utc::new(0, 4_102_444_800, Vec::new())?,
        network: Network(directory.into()),
        store: Store(store),
    };
    // What a person took from the Official Journal.
    let journal = Authority {
        publication: "https://journal.example/2019/oj".into(),
        location: "https://lists.example/lotl.xml".into(),
        certificates: vec![std::fs::read(directory.join("journal.der"))?],
    };

    let (kept, generation) = application.refresh("lotl-1.xml", &["AA"], None, &journal)?;
    application.store.replace(&kept, &generation)?;

    // Another process starts from the files. Its update stops before the index
    // is replaced, so the next one finds the first generation.
    let (kept, active) = application.restore()?;
    let active_parts = Some((&kept, &active));
    application.refresh("lotl-2.xml", &["BB"], active_parts, &journal)?;
    let (kept, active) = application.restore()?;
    assert_eq!(active.lotl().sequence_number(), 1);

    // The LOTL has a new signer, whom its pivot names. The list of AA was not
    // fetched again and stays.
    let active_parts = Some((&kept, &active));
    let (kept, generation) = application.refresh("lotl-2.xml", &["BB"], active_parts, &journal)?;
    application.store.replace(&kept, &generation)?;
    let (kept, active) = application.restore()?;
    assert_eq!(active.lotl().sequence_number(), 2);
    assert_eq!(active.pivots().count(), 1);
    for territory in ["AA", "BB"] {
        let list = active.list(territory);
        assert!(matches!(list, Some(Availability::Listed(_))), "{territory}");
    }

    // The older LOTL is authentic and comes too late.
    let active_parts = Some((&kept, &active));
    let refused = application.refresh("lotl-1.xml", &[], active_parts, &journal);
    let refused = refused.err().ok_or("a rollback was accepted")?;
    assert!(matches!(
        refused.downcast_ref(),
        Some(UpdateError::Refused {
            reason: Refusal::Rollback {
                active: 2,
                offered: 1
            },
            ..
        })
    ));
    println!("trusted lists: bootstrap, interrupted update, new signer, restart, rollback refused");
    Ok(())
}
