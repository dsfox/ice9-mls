//! Being taken out of a conversation and let in again must not cost the
//! messages that were already on their way.
//!
//! A phone comes back through an invitation, and the state it had is replaced
//! by the one the invitation describes. What it had read is stored as words;
//! what it had not read yet - arrived and not opened, or still on the server -
//! opens only with the old keys, and they went with the old state (#311).

use mls::{Error, Group, Identity};

struct Chat {
    alice: Identity,
    alices: Group,
    bob: Identity,
    id: Vec<u8>,
}

/// Alice and bob in one conversation, both at its epoch.
fn chat() -> Chat {
    let alice = Identity::new(b"1/alice").unwrap();
    let bob = Identity::new(b"2/bob").unwrap();
    let mut alices = Group::create(&alice).unwrap();
    let invitation = alices.add_member(&alice, &bob.key_package().unwrap()).unwrap();
    alices.accept_own_commit(&alice).unwrap();
    let id = Group::join(&bob, &invitation.welcome).unwrap().id();
    Chat { alice, alices, bob, id }
}

impl Chat {
    fn says(&mut self, text: &str) -> Vec<u8> {
        self.alices.encrypt(&self.alice, text.as_bytes()).unwrap()
    }

    /// Takes bob out, and answers with the commit that does it.
    fn take_out(&mut self) -> Vec<u8> {
        let out = self.alices.remove_members(&self.alice, &[b"2/bob"]).unwrap().unwrap();
        self.alices.accept_own_commit(&self.alice).unwrap();
        out
    }

    fn let_in(&mut self) {
        let back = self.alices.add_member(&self.alice, &self.bob.key_package().unwrap()).unwrap();
        self.alices.accept_own_commit(&self.alice).unwrap();
        Group::join(&self.bob, &back.welcome).unwrap();
    }

    fn bob_reads(&self, ciphertext: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        Group::load(&self.bob, &self.id).unwrap().unwrap().decrypt(&self.bob, ciphertext)
    }

    /// What every client does after every operation.
    fn restart_bob(&mut self) {
        self.bob = Identity::open(&self.bob.export().unwrap()).unwrap();
    }
}

fn opens(said: Result<Option<Vec<u8>>, Error>, text: &str, otherwise: &str) {
    match said {
        Ok(Some(words)) => assert_eq!(words, text.as_bytes()),
        other => panic!("{otherwise}: {other:?}"),
    }
}

/// The phone of #311: its state went back, it missed a change, and it is taken
/// out and let in again without ever applying either.
#[test]
fn a_phone_that_fell_behind_still_reads_what_it_had_not_opened() {
    let mut chat = chat();
    let unread = chat.says("before you fell behind");
    chat.take_out();
    chat.let_in();
    chat.restart_bob();

    let new = chat.says("welcome back");
    opens(chat.bob_reads(&new), "welcome back", "a new message does not open");
    opens(chat.bob_reads(&unread), "before you fell behind",
          "what was unread before it came back is lost for good");

    // Opened once, like any message: the key that opened it is spent.
    chat.restart_bob();
    assert!(chat.bob_reads(&unread).is_err(), "the same message opened twice");
}

/// A phone with nothing wrong with it applies its own removal first, and from
/// then on its state refuses everything.
#[test]
fn a_phone_taken_out_by_mistake_still_reads_what_it_had_not_opened() {
    let mut chat = chat();
    let first = chat.says("first");
    let second = chat.says("second");
    let out = chat.take_out();
    let mut bobs = Group::load(&chat.bob, &chat.id).unwrap().unwrap();
    assert!(bobs.apply_commit(&chat.bob, &out).unwrap());
    chat.restart_bob();
    opens(chat.bob_reads(&first), "first", "unread when it was taken out, and lost while outside");

    chat.let_in();
    chat.restart_bob();
    opens(chat.bob_reads(&second), "second", "unread when it was taken out, and lost on coming back");
}

/// A removal can also arrive the way a message does.
#[test]
fn a_removal_that_arrives_as_a_message_keeps_the_keys_too() {
    let mut chat = chat();
    let unread = chat.says("unread");
    let out = chat.take_out();
    assert!(chat.bob_reads(&out).unwrap().is_none());
    opens(chat.bob_reads(&unread), "unread", "unread when it was taken out, and lost");
}

/// What was said while it was outside was never written to it, and still is not.
#[test]
fn what_was_said_while_outside_stays_closed() {
    let mut chat = chat();
    chat.take_out();
    let outside = chat.says("while you were out");
    chat.let_in();
    assert!(chat.bob_reads(&outside).is_err());
}

/// Two comings back are covered and the third lets the first go: everything a
/// device knows is one blob, rewritten on every message.
#[test]
fn the_last_two_are_kept_and_no_more() {
    let mut chat = chat();
    let mut unread = Vec::new();
    let mut sizes = Vec::new();
    for round in 0..4 {
        unread.push(chat.says(&format!("round {round}")));
        chat.take_out();
        chat.let_in();
        chat.restart_bob();
        sizes.push(chat.bob.export().unwrap().len());
    }
    opens(chat.bob_reads(&unread[3]), "round 3", "the last is lost");
    opens(chat.bob_reads(&unread[2]), "round 2", "the one before it is lost");
    assert!(chat.bob_reads(&unread[1]).is_err());
    assert!(sizes[3] < sizes[1] + sizes[1] / 10, "the state keeps growing: {sizes:?}");
}

/// Letting go of a conversation is letting go of all of it.
#[test]
fn a_conversation_let_go_of_leaves_no_keys() {
    let empty = Identity::new(b"2/bob").unwrap().export().unwrap().len();
    let mut chat = chat();
    chat.take_out();
    chat.let_in();
    Group::forget(&chat.bob, &chat.id).unwrap();
    let left = chat.bob.export().unwrap().len();
    // Spent key packages leave nothing behind either, so this is a new device.
    assert!(left < empty + 600, "{left} bytes are left where a new device has {empty}");
}

/// The other conversations of the phone have nothing to do with any of it.
#[test]
fn another_conversation_is_not_touched() {
    let mut chat = chat();
    let mut other = Group::create(&chat.alice).unwrap();
    let invitation = other.add_member(&chat.alice, &chat.bob.key_package().unwrap()).unwrap();
    other.accept_own_commit(&chat.alice).unwrap();
    let id = Group::join(&chat.bob, &invitation.welcome).unwrap().id();
    let unread = other.encrypt(&chat.alice, b"elsewhere").unwrap();
    chat.take_out();
    chat.let_in();
    chat.restart_bob();
    let mut bobs = Group::load(&chat.bob, &id).unwrap().unwrap();
    opens(bobs.decrypt(&chat.bob, &unread), "elsewhere", "another conversation lost a message");
}
