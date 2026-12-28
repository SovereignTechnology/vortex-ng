//! The events already handled, so that one delivered again (by another relay, or again by the same one) is not
//! acted on twice.

use std::collections::{HashSet, VecDeque};

use nostr::prelude::EventId;

/// Event ids remembered.
const SEEN_CAP: usize = 100_000;

/// The last [`SEEN_CAP`] event ids handled. When it is full the oldest is forgotten, one for each new one: a
/// flood of new events cannot make it forget everything at once.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    ids: HashSet<EventId>,
    order: VecDeque<EventId>,
}

impl Seen {
    /// Remember `id`; `false` if it was known.
    pub(crate) fn insert(&mut self, id: EventId) -> bool {
        self.insert_within(SEEN_CAP, id)
    }

    fn insert_within(&mut self, cap: usize, id: EventId) -> bool {
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        while self.order.len() > cap {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_memory_forgets_only_the_oldest() {
        let id = |n: u8| EventId::from_byte_array([n; 32]);
        let mut seen = Seen::default();
        for n in 1..=3 {
            assert!(seen.insert_within(3, id(n)));
        }
        assert!(!seen.insert_within(3, id(1)));
        // The fourth takes the first one's place, and only that.
        assert!(seen.insert_within(3, id(4)));
        assert!(!seen.insert_within(3, id(2)));
        assert!(!seen.insert_within(3, id(3)));
        assert!(!seen.insert_within(3, id(4)));
        assert!(seen.insert_within(3, id(1)));
        assert_eq!((seen.ids.len(), seen.order.len()), (3, 3));
    }
}
