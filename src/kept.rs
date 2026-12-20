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
//! states of a conversation, and no state for longer than a month.

use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use openmls::prelude::tls_codec::Deserialize as TlsDeserialize;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

use crate::persistence::{read_chunk, write_chunk};
use crate::{Error, Identity, KEEP_PAST_EPOCHS};

const LABEL: &[u8] = b"ice9-kept:";
const STATES: usize = 2;
const SECONDS: u64 = 30 * 86_400;

type Entries = HashMap<Vec<u8>, Vec<u8>>;

/// A conversation's part of the storage, as it was when it was put aside.
pub(crate) struct Kept {
    at: u64,
    epoch: u64,
    entries: Entries,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

fn key(id: &[u8]) -> Vec<u8> {
    [LABEL, id].concat()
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
    Ok(Some(Kept { at: now(), epoch, entries }))
}

/// Puts a state aside, newest first.
pub(crate) fn put_aside(identity: &Identity, id: &[u8], state: Kept) -> Result<(), Error> {
    let mut states = read(identity, id)?;
    states.insert(0, state);
    states.truncate(STATES);
    write(identity, id, &states)
}

/// Opens a message with a state put aside, if one of them was ever given its
/// keys. Nothing, for any other reason it does not open: the refusal worth
/// telling is the present state's.
pub(crate) fn open(identity: &Identity, id: &[u8], ciphertext: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut states = read(identity, id)?;
    for state in &mut states {
        if let Some(text) = state.open(id, ciphertext)? {
            write(identity, id, &states)?;
            return Ok(Some(text));
        }
    }
    Ok(None)
}

pub(crate) fn drop_all(identity: &Identity, id: &[u8]) -> Result<(), Error> {
    identity.provider.storage().values.write().map_err(poisoned)?.remove(&key(id));
    Ok(())
}

/// Drops what has been kept for longer than it may be, of every conversation.
/// Called when a device is read back, so it does not wait for anybody to ask.
pub(crate) fn drop_expired(values: &mut Entries) {
    drop_older_than(values, now().saturating_sub(SECONDS));
}

fn drop_older_than(values: &mut Entries, then: u64) {
    values.retain(|key, value| {
        if !key.starts_with(LABEL) {
            return true;
        }
        // What cannot be read opens nothing.
        let Ok(mut states) = decode(value) else {
            return false;
        };
        states.retain(|state| state.at >= then);
        *value = encode(&states);
        !states.is_empty()
    });
}

impl Kept {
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

fn read(identity: &Identity, id: &[u8]) -> Result<Vec<Kept>, Error> {
    match identity.provider.storage().values.read().map_err(poisoned)?.get(&key(id)) {
        Some(value) => decode(value),
        None => Ok(Vec::new()),
    }
}

fn write(identity: &Identity, id: &[u8], states: &[Kept]) -> Result<(), Error> {
    identity.provider.storage().values.write().map_err(poisoned)?.insert(key(id), encode(states));
    Ok(())
}

fn encode(states: &[Kept]) -> Vec<u8> {
    let mut out = Vec::new();
    for state in states {
        out.extend_from_slice(&state.at.to_be_bytes());
        out.extend_from_slice(&state.epoch.to_be_bytes());
        out.extend_from_slice(&(state.entries.len() as u32).to_be_bytes());
        for (key, value) in &state.entries {
            write_chunk(&mut out, key);
            write_chunk(&mut out, value);
        }
    }
    out
}

fn decode(value: &[u8]) -> Result<Vec<Kept>, Error> {
    let short = |_| Error::Crypto("the keys put aside end before their contents".into());
    let mut cursor = Cursor::new(value);
    let mut states = Vec::new();
    while (cursor.position() as usize) < value.len() {
        let (mut at, mut epoch, mut count) = ([0u8; 8], [0u8; 8], [0u8; 4]);
        cursor.read_exact(&mut at).map_err(short)?;
        cursor.read_exact(&mut epoch).map_err(short)?;
        cursor.read_exact(&mut count).map_err(short)?;
        let mut entries = Entries::new();
        for _ in 0..u32::from_be_bytes(count) {
            let key = read_chunk(&mut cursor)?;
            entries.insert(key, read_chunk(&mut cursor)?);
        }
        states.push(Kept { at: u64::from_be_bytes(at), epoch: u64::from_be_bytes(epoch), entries });
    }
    Ok(states)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(ages: &[u64]) -> Entries {
        let states: Vec<Kept> = ages
            .iter()
            .map(|at| Kept { at: *at, epoch: 1, entries: Entries::from([(vec![1], vec![2, 3])]) })
            .collect();
        Entries::from([(key(b"chat"), encode(&states)), (b"anything else".to_vec(), vec![9])])
    }

    #[test]
    fn a_month_is_as_long_as_a_state_is_kept() {
        let mut some = values(&[100, 50]);
        drop_older_than(&mut some, 60);
        let left = decode(&some[&key(b"chat")]).unwrap();
        assert_eq!(left.iter().map(|state| state.at).collect::<Vec<_>>(), [100]);
        assert_eq!(left[0].entries[&vec![1u8]], [2, 3]);

        drop_older_than(&mut some, 101);
        assert_eq!(some.len(), 1, "an expired state left its key behind");
        assert!(some.contains_key(b"anything else".as_slice()));
    }

    #[test]
    fn what_was_cut_short_is_dropped_and_not_half_read() {
        let mut broken = values(&[100]);
        broken.get_mut(&key(b"chat")).unwrap().pop();
        drop_older_than(&mut broken, 0);
        assert!(!broken.contains_key(&key(b"chat")));
    }
}
