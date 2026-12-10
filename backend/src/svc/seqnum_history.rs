//
// Copyright 2026 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only
//

use crate::{rtp::FullSequenceNumber, svc::sliding_bit_window::SlidingBitWindow};

/// Inbound seqnums tracked by `SeqnumHistory`. We track 2 * 64 = 128 seqnums.
/// There is no point in tracking any more than that as the RTP processing code
/// only goes back 128 packets.
type SeqnumWindow = SlidingBitWindow<2, 2>;

// Packets that were dropped for the receiver and grew its seqnum offset.
const DROPPED: usize = 0;
// Packets that were forwarded to the receiver.
const FORWARDED: usize = 1;

/// Instances of `SeqnumHistory` track, for a single receiver, what happened to the most recent
/// inbound packets, so that a late packet can be forwarded with the outbound seqnum it would
/// have had.
///
/// A receiver's outbound seqnum is the inbound seqnum minus the receiver's seqnum offset, and
/// the offset grows by one whenever a packet with a new maximum inbound seqnum is dropped for
/// the receiver. A packet that was lost upstream therefore leaves a gap in the receiver's
/// outbound seqnums, at its inbound seqnum minus the offset in effect at the time. That offset
/// is the current one minus the drops of packets with higher inbound seqnums since.
#[derive(Debug, Default)]
pub struct SeqnumHistory {
    oldest: Option<FullSequenceNumber>,
    window: SeqnumWindow,
}

impl SeqnumHistory {
    pub const fn new() -> Self {
        Self {
            oldest: None,
            window: SeqnumWindow::new(),
        }
    }

    /// Records a packet with a new maximum inbound seqnum. Must be called before the packet is
    /// dropped or forwarded.
    pub fn on_new_max_seqnum(&mut self, seqnum: FullSequenceNumber) {
        self.oldest.get_or_insert(seqnum);
        self.window.advance_to(seqnum);
    }

    /// Records that the packet with the newest inbound seqnum was dropped for the receiver,
    /// growing its seqnum offset.
    pub fn on_newest_dropped(&mut self) {
        if let Some(newest) = self.window.newest() {
            self.window.set(DROPPED, newest);
        }
    }

    /// Records that the packet with the given inbound seqnum was forwarded to the receiver.
    pub fn on_forwarded(&mut self, seqnum: FullSequenceNumber) {
        self.window.set(FORWARDED, seqnum);
    }

    /// Returns the outbound seqnum that a late packet with the given inbound seqnum would have
    /// had, given the receiver's current seqnum offset. Returns `None` if the packet is older
    /// than the window, predates the receiver, or was already forwarded or dropped.
    pub fn late_outbound_seqnum(
        &self,
        seqnum: FullSequenceNumber,
        seqnum_offset: FullSequenceNumber,
    ) -> Option<FullSequenceNumber> {
        if self.oldest.is_none_or(|oldest| seqnum < oldest)
            || self.window.newest().is_none_or(|newest| seqnum >= newest)
            || self.window.get(FORWARDED, seqnum)
            || self.window.get(DROPPED, seqnum)
        {
            return None;
        }
        // Only the drops of packets with higher inbound seqnums grew the offset since.
        let later_drops = self.window.count_newer(DROPPED, seqnum)? as FullSequenceNumber;
        seqnum.checked_sub(seqnum_offset.checked_sub(later_drops)?)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const WINDOW_SIZE: usize = SeqnumWindow::SIZE;

    #[test]
    fn test_late_packet_fills_its_gap() {
        let mut history = SeqnumHistory::new();
        let mut offset = 0;

        // 10 forwarded as 10, 11 lost, 12 dropped, 13 forwarded as 12.
        history.on_new_max_seqnum(10);
        history.on_forwarded(10);
        history.on_new_max_seqnum(12);
        history.on_newest_dropped();
        offset += 1;
        history.on_new_max_seqnum(13);
        history.on_forwarded(13);

        assert_eq!(history.late_outbound_seqnum(11, offset), Some(11));
    }

    #[test]
    fn test_forwarded_or_dropped_packet_is_not_late() {
        let mut history = SeqnumHistory::new();
        history.on_new_max_seqnum(10);
        history.on_forwarded(10);
        history.on_new_max_seqnum(11);
        history.on_newest_dropped();
        history.on_new_max_seqnum(12);
        history.on_forwarded(12);

        assert_eq!(history.late_outbound_seqnum(10, 1), None);
        assert_eq!(history.late_outbound_seqnum(11, 1), None);
        // The newest seqnum, and anything newer, can't be late.
        assert_eq!(history.late_outbound_seqnum(12, 1), None);
        assert_eq!(history.late_outbound_seqnum(13, 1), None);
    }

    #[test]
    fn test_late_packet_outside_history_is_not_forwarded() {
        let mut history = SeqnumHistory::new();
        assert_eq!(history.late_outbound_seqnum(10, 0), None);

        // Predates the receiver.
        history.on_new_max_seqnum(100);
        history.on_forwarded(100);
        history.on_new_max_seqnum(102);
        history.on_forwarded(102);
        assert_eq!(history.late_outbound_seqnum(99, 0), None);
        assert_eq!(history.late_outbound_seqnum(101, 0), Some(101));

        // Older than the window.
        let newest = 101 + WINDOW_SIZE as FullSequenceNumber;
        history.on_new_max_seqnum(newest);
        history.on_forwarded(newest);
        assert_eq!(history.late_outbound_seqnum(101, 0), None);
        assert_eq!(
            history.late_outbound_seqnum(newest - 1, 0),
            Some(newest - 1)
        );
    }

    /// Simulates a receiver's seqnum rewriting over random losses and drops, and checks that
    /// every lost packet maps to the gap it left, which no forwarded packet uses.
    #[test]
    fn test_late_outbound_seqnum_matches_model() {
        let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_random = move || {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state % 100
        };

        let mut history = SeqnumHistory::new();
        let mut offset: FullSequenceNumber = 50;
        let mut sent = HashSet::new();
        let mut lost = Vec::new();
        let mut oldest_arrived = None;
        let mut newest_arrived = None;

        for seqnum in 100..3000 {
            match next_random() {
                // Lost upstream: remember the gap it leaves.
                0..10 => lost.push((seqnum, seqnum - offset)),
                // Dropped for the receiver.
                10..60 => {
                    history.on_new_max_seqnum(seqnum);
                    history.on_newest_dropped();
                    offset += 1;
                    oldest_arrived.get_or_insert(seqnum);
                    newest_arrived = Some(seqnum);
                }
                // Forwarded.
                _ => {
                    history.on_new_max_seqnum(seqnum);
                    history.on_forwarded(seqnum);
                    assert!(sent.insert(seqnum - offset));
                    oldest_arrived.get_or_insert(seqnum);
                    newest_arrived = Some(seqnum);
                }
            }

            // Packets lost between the first and the newest arrival, within the window, can be
            // forwarded into their gaps.
            for &(lost_seqnum, gap) in &lost {
                let late = history.late_outbound_seqnum(lost_seqnum, offset);
                let in_history = oldest_arrived.is_some_and(|v| lost_seqnum > v)
                    && newest_arrived.is_some_and(|v| {
                        lost_seqnum < v && v - lost_seqnum < WINDOW_SIZE as FullSequenceNumber
                    });
                if in_history {
                    assert_eq!(late, Some(gap));
                    assert!(!sent.contains(&gap));
                } else {
                    assert_eq!(late, None);
                }
            }
            lost.retain(|&(lost_seqnum, _)| {
                seqnum - lost_seqnum < 2 * WINDOW_SIZE as FullSequenceNumber
            });
        }
    }
}
