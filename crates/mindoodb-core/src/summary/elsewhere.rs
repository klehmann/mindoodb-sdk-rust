//! Documents for a summary that other workers of a browser replay: there the core has one thread, and nobody can wait
//! for another one. So it is done before the summary is asked for: `ahead` gives what a part of the documents needs,
//! already checked and decrypted, `read_packet` replays that anywhere, without a tenant, and `take_in` writes it down.
//! Whatever is missing or out of date by then is read here, as if there had been no others.
use super::*;
use crate::contents::Contents;
use crate::doc::{Opens, Sifted};
use crate::{plan, Entry, EntryMeta};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::ops::Range;

/// Fewer entries than this are not worth it.
const FEW: i64 = 500;
/// So many entries are looked at for one packet.
const PACKET: usize = 300;
/// Bytes of a packet. Documents that do not fit are read here.
const ROOM: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Packet {
    config: SummaryConfig,
    budget: Option<u64>,
    docs: Vec<Doc>,
}
#[derive(Serialize, Deserialize)]
struct Doc {
    id: String,
    strict: bool,
    metas: Vec<EntryMeta>,
    /// Which of them, and where their content is behind the packet.
    contents: Vec<(usize, Range<usize>)>,
}
/// Documents that are being read elsewhere.
pub struct Ahead {
    pub packet: Vec<u8>,
    /// Where the next one begins, if there is one.
    pub next: Option<i64>,
    stamp: String,
    places: Vec<(String, i64)>,
    /// How many documents are done after it.
    count: usize,
}

struct Unpacked<'p> {
    doc: &'p Doc,
    bytes: &'p [u8],
}
impl Contents for Unpacked<'_> {
    fn each(&self, ids: &[String], f: &mut dyn FnMut(Entry, bool) -> Result<()>) -> Result<()> {
        for id in ids {
            let found = self.doc.contents.iter().find_map(|(i, at)| Some((self.doc.metas.get(*i).filter(|m| m.id == *id)?, at)));
            let (meta, at) = found.context("not in the packet")?;
            f(Entry { meta: meta.clone(), data: self.bytes.get(at.clone()).context("the packet is cut off")?.to_vec() }, true)?;
        }
        Ok(())
    }
}
/// Its contents are open already.
struct Open;
impl Opens for Open {
    fn open(&self, _: &str, data: &[u8]) -> Result<Vec<u8>> {
        Ok(data.to_vec())
    }
}

/// What the documents of `Ahead::packet` give, for `take_in`.
pub fn read_packet(packet: &[u8]) -> Result<Vec<u8>> {
    let (head, rest) = packet.split_first_chunk::<4>().context("the packet is cut off")?;
    let (head, bytes) = rest.split_at_checked(u32::from_le_bytes(*head) as usize).context("the packet is cut off")?;
    let packet: Packet = serde_json::from_slice(head)?;
    load::set_budget(packet.budget)?;
    // Without an answer it is read again, where it is known what is wrong.
    let read = |doc: &Doc| {
        let sifted = Sifted { metas: doc.metas.clone(), refused: vec![], seen: Default::default(), strict: doc.strict };
        found(&Document::load_from(&Unpacked { doc, bytes }, &Open, &doc.id, sifted).ok()?, &packet.config).ok()
    };
    Ok(serde_json::to_vec(&packet.docs.iter().map(read).collect::<Vec<Option<Found>>>())?)
}

impl Summary<'_> {
    /// What the found documents depend on, besides their own entries.
    fn stamp(&self, rules: &Rules) -> Result<String> {
        let cursor = self.db.tenant.keys().cursor();
        let keys = self.db.tenant.key_state()?;
        let directory = self.db.tenant.directory()?.serial;
        let store = self.db.store();
        Ok(format!("{} {directory} {cursor} {keys} {} {} {:?}", rules.serial, store.epoch, store.removals(), load::budget()))
    }
    /// The documents behind `after`, from where the summary is if that is none. None if there are not enough.
    pub fn ahead(&self, after: Option<i64>) -> Result<Option<Ahead>> {
        if self.db.draft.is_some() || self.db.until.is_some() {
            return Ok(None);
        }
        let _one = self.shared.updating.lock().unwrap();
        let after = match after {
            Some(after) => after,
            None => {
                let far = |s: &Self| s.db.store().max_order() - s.shared.table().state.cursor >= FEW;
                if !far(self) {
                    return Ok(None);
                }
                self.db.settle()?;
                self.rules()?;
                self.compare_with_store()?;
                let state = &self.shared.table().state;
                if state.backfill.is_some() {
                    return Ok(None);
                }
                state.cursor
            }
        };
        let rules = self.rules()?;
        let stamp = self.stamp(&rules)?;
        let (docs, next) = self.db.store().changed_part(after, None, PACKET)?;
        let (mut packed, mut places, mut bytes) = (vec![], vec![], vec![]);
        let count = docs.len();
        for (id, place) in docs {
            if id == SETUP_DOC || !rules.config.has_doc(&id) {
                continue;
            }
            match self.pack(&id, &mut bytes) {
                Ok(Some(doc)) => {
                    packed.push(doc);
                    places.push((id, place));
                }
                Err(e) if is_storage(&e) => return Err(e),
                _ => {}
            }
        }
        let head = serde_json::to_vec(&Packet { config: rules.config.clone(), budget: load::budget(), docs: packed })?;
        let packet = [&(head.len() as u32).to_le_bytes()[..], &head, &bytes].concat();
        Ok(Some(Ahead { packet, next, stamp, places, count }))
    }
    /// None if it has to be read here.
    fn pack(&self, id: &str, bytes: &mut Vec<u8>) -> Result<Option<Doc>> {
        let metas = self.db.store().doc_metas(id)?;
        let keys = self.db.ring_for(&metas)?;
        // Before the store is locked.
        let Sifted { metas, strict, .. } = self.db.sift(Some(&keys), metas, true)?;
        let mut metas = plan::grounded(metas);
        if metas.is_empty() || bytes.len() + metas.iter().map(|m| m.encrypted_size.max(0) as usize).sum::<usize>() > ROOM {
            return Ok(None);
        }
        let plan = plan::plan(id, &metas);
        let wanted: Vec<String> = plan.snapshot.into_iter().chain(plan.apply).collect();
        let (mut contents, mut is_whole, start) = (vec![], true, bytes.len());
        self.db.store.each(&wanted, &mut |e, is_genuine| {
            let i = metas.iter().position(|m| m.id == e.meta.id).filter(|_| is_genuine);
            let Some(i) = i else {
                is_whole = false;
                return Ok(());
            };
            let from = bytes.len();
            bytes.extend(keys.decrypt(&e.meta.decryption_key_id, &e.data)?);
            contents.push((i, from..bytes.len()));
            Ok(())
        })?;
        if !is_whole || contents.len() != wanted.len() {
            bytes.truncate(start);
            return Ok(None);
        }
        for m in &mut metas {
            if m.is_versioned() {
                // Without its signature it would look older.
                m.extra.insert("entryVersion".into(), 2.into());
            }
            // Checked, and long.
            m.signature.clear();
            m.created_by_public_key.clear();
            (m.metadata_signature, m.received_date_signature, m.received_by_public_key) = (None, None, None);
            (m.provenance, m.recipients, m.attachment_refs) = (None, None, None);
        }
        Ok(Some(Doc { id: id.into(), strict, metas, contents }))
    }
    /// `answer` is what `read_packet` made of the packet; it may be empty. Those of one database come in their order.
    pub fn take_in(&self, ahead: Ahead, answer: &[u8]) -> Result<()> {
        let found: Vec<Option<Found>> = serde_json::from_slice(answer).unwrap_or_default();
        let rules = self.rules()?;
        if found.len() == ahead.places.len() && self.stamp(&rules)? == ahead.stamp {
            let mut written = self.shared.written.lock().unwrap();
            for ((id, place), found) in ahead.places.into_iter().zip(found) {
                if let Some(found) = found {
                    written.insert(id, Written { place, serial: rules.serial, found });
                }
            }
        }
        self.update_some(&UpdateOptions::default(), Some(ahead.count)).map(|_| ())
    }
}
