//! The keys of a conversation this device was taken out of, kept for what it
//! had not read yet.
//!
//! Coming back into a conversation replaces the state this device had with the
//! one the invitation describes. A message written to the old state and not
//! opened by then opens with nothing else, so the old state is put aside rather
//! than dropped, and asked when the present one refuses a message (#311).
//!
//! It only ever opens. Nothing is encrypted with it and no commit is applied to
//! it, so it stays at the epoch it was put aside at, and a message still opens
//! once: the ratchet's step is written back here like everywhere else.
//!
//! It is a trade against forward secrecy, so it is bounded twice: the last two
//! states of a conversation, and no state for longer than a month. A device that
//! was taken out and never let in again also has what openmls leaves in the
//! conversation itself, which nothing here can open a message with.

use std::collections::HashMap;
use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use openmls::prelude::tls_codec::Deserialize as TlsDeserialize;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

use crate::persistence::{read_chunk, write_chunk, LONGEST_CHUNK};
use crate::{Error, Identity, KEEP_PAST_EPOCHS};

const LABEL: &[u8] = b"ice9-kept:";
const STATES: usize = 2;
const LIFE: u64 = 30 * 86_400 * 1000;

type Entries = HashMap<Vec<u8>, Vec<u8>>;

/// A conversation's part of the storage, as it was when it was put aside.
pub(crate) struct Kept {
    epoch: u64,
    entries: Entries,
}

/// Milliseconds, as everywhere here.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

/// One entry of the storage for each state. The moment it was put aside is in
/// the name, so telling that one has expired takes no reading of what it holds -
/// and that is asked each time the device is written out.
fn key(at: u64, id: &[u8]) -> Vec<u8> {
    [LABEL, &at.to_be_bytes(), id].concat()
}

fn put_at(key: &[u8]) -> Option<(u64, &[u8])> {
    let (at, id) = key.strip_prefix(LABEL)?.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*at), id))
}

fn poisoned<T>(_: T) -> Error {
    Error::Crypto("the storage is poisoned".into())
}

/// What the storage holds about one conversation: exactly what deleting it
/// would take, which is asked of the library instead of guessed from its keys.
pub(crate) fn state_of(identity: &Identity, id: &[u8]) -> Result<Option<Kept>, Error> {
    let all = identity.provider.storage().values.read().map_err(poisoned)?.clone();
    let aside = provider_with(all.clone())?;
    let Some(mut group) = MlsGroup::load(aside.storage(), &GroupId::from_slice(id))
        .map_err(|e| Error::Group(format!("cannot reopen the conversation: {e:?}")))?
    else {
        return Ok(None);
    };
    let epoch = group.epoch().as_u64();
    group
        .delete(aside.storage())
        .map_err(|e| Error::Group(format!("cannot tell the conversation's keys apart: {e:?}")))?;
    let others = aside.storage().values.read().map_err(poisoned)?;
    let entries = all.into_iter().filter(|(k, _)| !others.contains_key(k)).collect();
    Ok(Some(Kept { epoch, entries }))
}

/// Puts a state aside, and lets go of the oldest beyond the last two.
pub(crate) fn put_aside(identity: &Identity, id: &[u8], state: Kept) -> Result<(), Error> {
    let value = state.encode();
    // A value longer than this would leave a device that cannot be read back,
    // with every conversation it has. What was unread in this one is less.
    if value.len() > LONGEST_CHUNK {
        return Ok(());
    }
    let mut values = identity.provider.storage().values.write().map_err(poisoned)?;
    let names = names_of(&values, id);
    let mut at = now();
    if let Some((newest, _)) = names.first().and_then(|name| put_at(name)) {
        at = at.max(newest + 1);
    }
    for name in names.iter().skip(STATES - 1) {
        values.remove(name);
    }
    values.insert(key(at, id), value);
    Ok(())
}

/// Opens a message with a state put aside, if one of them was ever given its
/// keys. Nothing, for any other reason it does not open: the refusal worth
/// telling is the present state's.
pub(crate) fn open(identity: &Identity, id: &[u8], ciphertext: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    // Held throughout, so that the key a message spends is spent for everybody.
    let mut values = identity.provider.storage().values.write().map_err(poisoned)?;
    drop_expired(&mut values);
    for name in names_of(&values, id) {
        let Some(mut state) = values.get(&name).and_then(|value| Kept::decode(value)) else {
            continue;
        };
        if let Some(text) = state.open(id, ciphertext)? {
            // Too long to be read back, it goes: left as it was, it would open
            // this message again.
            let spent = state.encode();
            if spent.len() > LONGEST_CHUNK {
                values.remove(&name);
            } else {
                values.insert(name, spent);
            }
            return Ok(Some(text));
        }
    }
    Ok(None)
}

pub(crate) fn drop_all(identity: &Identity, id: &[u8]) -> Result<(), Error> {
    let mut values = identity.provider.storage().values.write().map_err(poisoned)?;
    values.retain(|name, _| put_at(name).map_or(true, |(_, whose)| whose != id));
    Ok(())
}

/// Drops what has been kept for longer than it may be, of every conversation.
/// Called whenever a device is read back, written out or asked for an old key.
pub(crate) fn drop_expired(values: &mut Entries) {
    drop_expired_at(values, now());
}

fn drop_expired_at(values: &mut Entries, now: u64) {
    let then = now.saturating_sub(LIFE);
    values.retain(|name, _| put_at(name).map_or(true, |(at, _)| at >= then));

    // Put aside while the clock was ahead: their month begins now, or they
    // would outlast the difference. So does the second of one millisecond, and
    // the first makes room for it: no two of a conversation share a stamp, and
    // the newest stays the newest (#369).
    let mut names: Vec<Vec<u8>> = values.keys().filter(|name| put_at(name).is_some()).cloned().collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    let mut latest: HashMap<&[u8], u64> = HashMap::new();
    let mut moves = Vec::new();
    for name in &names {
        let Some((at, id)) = put_at(name) else { continue };
        let limit = latest.entry(id).or_insert(now);
        let to = at.min(*limit);
        *limit = to.saturating_sub(1);
        if to != at {
            moves.push((name, key(to, id)));
        }
    }
    // Oldest first: each leaves its place before a newer one takes it.
    for (name, to) in moves.into_iter().rev() {
        if let Some(value) = values.remove(name) {
            values.insert(to, value);
        }
    }
}

/// The states put aside for one conversation, newest first.
fn names_of(values: &Entries, id: &[u8]) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = values
        .keys()
        .filter(|name| put_at(name).map_or(false, |(_, whose)| whose == id))
        .cloned()
        .collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    names
}

impl Kept {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.epoch.to_be_bytes().to_vec();
        for (key, value) in &self.entries {
            write_chunk(&mut out, key);
            write_chunk(&mut out, value);
        }
        out
    }

    /// Nothing, for what was cut short: it would open nothing.
    fn decode(value: &[u8]) -> Option<Kept> {
        let (epoch, chunks) = value.split_first_chunk::<8>()?;
        let mut cursor = Cursor::new(chunks);
        let mut entries = Entries::new();
        while (cursor.position() as usize) < chunks.len() {
            let key = read_chunk(&mut cursor).ok()?;
            entries.insert(key, read_chunk(&mut cursor).ok()?);
        }
        Some(Kept { epoch: u64::from_be_bytes(*epoch), entries })
    }

    fn open(&mut self, id: &[u8], ciphertext: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let Some(message) = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .ok()
            .and_then(|message| message.try_into_protocol_message().ok())
        else {
            return Ok(None);
        };
        // Asked before anything is rebuilt: a chat may hold hundreds of
        // messages that open with nothing, and each is tried again and again.
        let epoch = message.epoch().as_u64();
        if epoch > self.epoch || epoch + (KEEP_PAST_EPOCHS as u64) < self.epoch {
            return Ok(None);
        }
        let aside = provider_with(self.entries.clone())?;
        let Ok(Some(mut group)) = MlsGroup::load(aside.storage(), &GroupId::from_slice(id)) else {
            return Ok(None);
        };
        let Ok(processed) = group.process_message(&aside, message) else {
            return Ok(None);
        };
        let ProcessedMessageContent::ApplicationMessage(text) = processed.into_content() else {
            return Ok(None);
        };
        self.entries = aside.storage().values.read().map_err(poisoned)?.clone();
        Ok(Some(text.into_bytes()))
    }
}

fn provider_with(entries: Entries) -> Result<OpenMlsRustCrypto, Error> {
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().map_err(poisoned)? = entries;
    Ok(provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Group;

    /// A device let in again, with one message it had not read.
    fn let_in_again() -> (Identity, Vec<u8>, Vec<u8>) {
        let alice = Identity::new(b"1/alice").unwrap();
        let bob = Identity::new(b"2/bob").unwrap();
        let mut alices = Group::create(&alice).unwrap();
        let first = alices.add_member(&alice, &bob.key_package().unwrap()).unwrap();
        alices.accept_own_commit(&alice).unwrap();
        let id = Group::join(&bob, &first.welcome).unwrap().id();
        let unread = alices.encrypt(&alice, b"unread").unwrap();
        alices.remove_members(&alice, &[b"2/bob"]).unwrap();
        alices.accept_own_commit(&alice).unwrap();
        let again = alices.add_member(&alice, &bob.key_package().unwrap()).unwrap();
        alices.accept_own_commit(&alice).unwrap();
        Group::join(&bob, &again.welcome).unwrap();
        (bob, id, unread)
    }

    /// Makes what was put aside this much older.
    fn age(identity: &Identity, by: u64) {
        let mut values = identity.provider.storage().values.write().unwrap();
        let names: Vec<_> = values.keys().filter(|name| put_at(name).is_some()).cloned().collect();
        assert!(!names.is_empty(), "nothing was put aside");
        for name in names {
            let value = values.remove(&name).unwrap();
            let (at, id) = put_at(&name).unwrap();
            values.insert(key(at - by, id), value);
        }
    }

    /// A device let in again twice, with a message it had not read each time.
    fn let_in_again_twice() -> (Identity, Vec<u8>, [Vec<u8>; 2]) {
        let alice = Identity::new(b"1/alice").unwrap();
        let bob = Identity::new(b"2/bob").unwrap();
        let mut alices = Group::create(&alice).unwrap();
        let mut let_in = || {
            let invitation = alices.add_member(&alice, &bob.key_package().unwrap()).unwrap();
            alices.accept_own_commit(&alice).unwrap();
            let id = Group::join(&bob, &invitation.welcome).unwrap().id();
            let unread = alices.encrypt(&alice, b"unread").unwrap();
            alices.remove_members(&alice, &[b"2/bob"]).unwrap();
            alices.accept_own_commit(&alice).unwrap();
            (id, unread)
        };
        let (id, older) = let_in();
        let (_, newer) = let_in();
        let_in();
        (bob, id, [older, newer])
    }

    /// Gives the two states the stamps of one millisecond, `at`: the second is
    /// one ahead of the clock.
    fn put_aside_within_one_millisecond(identity: &Identity, id: &[u8], at: u64) {
        let mut values = identity.provider.storage().values.write().unwrap();
        let names = names_of(&values, id);
        assert_eq!(names.len(), 2, "two states were to be put aside");
        let [newer, older] = [0, 1].map(|n| values.remove(&names[n]).unwrap());
        values.insert(key(at, id), older);
        values.insert(key(at + 1, id), newer);
    }

    fn holds_any(values: &[u8]) -> bool {
        values.windows(LABEL.len()).any(|window| window == LABEL)
    }

    #[test]
    fn a_month_is_as_long_as_a_state_is_kept() {
        let (bob, id, unread) = let_in_again();
        age(&bob, LIFE - 60_000);
        assert!(holds_any(&bob.export().unwrap()));
        let mut bobs = Group::load(&bob, &id).unwrap().unwrap();
        assert_eq!(bobs.decrypt(&bob, &unread).unwrap().unwrap(), b"unread");
    }

    /// Without the app being started again in between: it can run for weeks.
    #[test]
    fn an_expired_state_opens_nothing_and_is_not_written_out() {
        let (bob, id, unread) = let_in_again();
        age(&bob, LIFE + 1);
        let mut bobs = Group::load(&bob, &id).unwrap().unwrap();
        assert!(bobs.decrypt(&bob, &unread).is_err(), "an expired key opened a message");

        let (bob, _, _) = let_in_again();
        age(&bob, LIFE + 1);
        assert!(!holds_any(&bob.export().unwrap()), "an expired key was written out again");
    }

    /// The phone's clock was years ahead when the states were put aside, and
    /// has been set right since.
    #[test]
    fn a_clock_that_was_ahead_does_not_keep_a_state_for_years() {
        let (bob, id, _) = let_in_again();
        put_aside(&bob, &id, Kept { epoch: 7, entries: Entries::new() }).unwrap();
        let ahead = 4 * 365 * 86_400 * 1000;
        {
            let mut values = bob.provider.storage().values.write().unwrap();
            for name in names_of(&values, &id) {
                let value = values.remove(&name).unwrap();
                values.insert(key(put_at(&name).unwrap().0 + ahead, &id), value);
            }
        }
        bob.export().unwrap();
        let values = bob.provider.storage().values.read().unwrap();
        let names = names_of(&values, &id);
        assert_eq!(names.len(), 2, "a wrong clock cost the keys");
        assert!(names.iter().all(|name| put_at(name).unwrap().0 <= now()), "kept for years");
        assert_eq!(Kept::decode(&values[&names[0]]).unwrap().epoch, 7, "the newest is not first any more");
    }

    /// The clock had not moved on when the device was written out (#369).
    #[test]
    fn two_states_put_aside_within_one_millisecond_both_open() {
        let (bob, id, unread) = let_in_again_twice();
        let at = now();
        put_aside_within_one_millisecond(&bob, &id, at);
        drop_expired_at(&mut bob.provider.storage().values.write().unwrap(), at);
        let mut bobs = Group::load(&bob, &id).unwrap().unwrap();
        for (which, message) in ["older", "newer"].iter().zip(&unread) {
            let text = bobs.decrypt(&bob, message).unwrap_or_else(|e| panic!("the {which} is lost: {e:?}"));
            assert_eq!(text.unwrap(), b"unread");
        }
    }

    /// The oldest is the one let go of, so the order decides which keys are lost.
    #[test]
    fn another_conversation_does_not_change_which_state_is_newest() {
        let (bob, id, _) = let_in_again_twice();
        let at = now();
        put_aside_within_one_millisecond(&bob, &id, at);
        let mut values = bob.provider.storage().values.write().unwrap();
        // Sorts after any conversation of the library's, whose names are shorter.
        let other = [0xff; 32];
        values.insert(key(at + 1, &other), Kept { epoch: 7, entries: Entries::new() }.encode());
        drop_expired_at(&mut values, at);
        let epochs: Vec<u64> =
            names_of(&values, &id).iter().map(|name| Kept::decode(&values[name]).unwrap().epoch).collect();
        assert_eq!(epochs.len(), 2, "a state is lost");
        assert!(epochs[0] > epochs[1], "the newest is not first any more: {epochs:?}");
        assert_eq!(names_of(&values, &other).len(), 1, "the other conversation lost its state");
    }

    #[test]
    fn a_state_too_long_to_be_read_back_is_not_kept() {
        let bob = Identity::new(b"2/bob").unwrap();
        let huge = Entries::from([(vec![1], vec![0; LONGEST_CHUNK])]);
        put_aside(&bob, b"chat", Kept { epoch: 1, entries: huge }).unwrap();
        Identity::open(&bob.export().unwrap()).expect("the device cannot be read back");
    }

    #[test]
    fn what_was_cut_short_is_not_half_read() {
        let mut value = Kept { epoch: 1, entries: Entries::from([(vec![1], vec![2, 3])]) }.encode();
        assert!(Kept::decode(&value).is_some());
        value.pop();
        assert!(Kept::decode(&value).is_none());
    }
}
