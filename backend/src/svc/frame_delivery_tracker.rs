//
// Copyright 2026 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only
//

use crate::{rtp::FullFrameNumber, svc::sliding_bit_window::SlidingBitWindow};

/// Frames tracked by `FrameDeliveryTracker`. We track up to 4 * 64 = 256 frames. Late packets
/// are only forwarded while `SeqnumHistory` still knows their seqnum, which is at most 128
/// packets back, and every frame has at least one packet, so this covers every frame a late
/// packet can belong to.
type FrameWindow = SlidingBitWindow<4, 1>;

const FORWARDED: usize = 0;

/// Instances of `FrameDeliveryTracker` track, for a single receiver, which of the most recent
/// frames had at least one of their packets forwarded to it. A late packet of such a frame
/// belongs to the receiver, even if the receiver has since switched to a decode target that
/// does not include the frame.
#[derive(Debug, Default)]
pub struct FrameDeliveryTracker {
    window: FrameWindow,
}

impl FrameDeliveryTracker {
    pub const fn new() -> Self {
        Self {
            window: FrameWindow::new(),
        }
    }

    /// Records that a packet of the given frame was forwarded to the receiver.
    pub fn on_packet_forwarded(&mut self, frame_number: FullFrameNumber) {
        self.window.advance_to(frame_number);
        self.window.set(FORWARDED, frame_number);
    }

    /// Returns `true` if at least one packet of the given frame was forwarded to the receiver.
    /// Frames outside the window were not forwarded.
    pub fn at_least_one_packet_forwarded(&self, frame_number: FullFrameNumber) -> bool {
        self.window.get(FORWARDED, frame_number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW_SIZE: usize = FrameWindow::SIZE;

    #[test]
    fn test_forwarded_frame_is_tracked() {
        let mut frames = FrameDeliveryTracker::new();
        frames.on_packet_forwarded(10);
        frames.on_packet_forwarded(10);
        assert!(frames.at_least_one_packet_forwarded(10));
    }

    #[test]
    fn test_unknown_frame_is_not_forwarded() {
        let mut frames = FrameDeliveryTracker::new();
        assert!(!frames.at_least_one_packet_forwarded(10));

        frames.on_packet_forwarded(10);
        // Skipped over, never seen.
        frames.on_packet_forwarded(12);
        assert!(!frames.at_least_one_packet_forwarded(11));
        // Newer than the newest frame.
        assert!(!frames.at_least_one_packet_forwarded(13));
    }

    #[test]
    fn test_window_slides() {
        let mut frames = FrameDeliveryTracker::new();
        frames.on_packet_forwarded(10);

        frames.on_packet_forwarded(10 + WINDOW_SIZE as FullFrameNumber - 1);
        assert!(frames.at_least_one_packet_forwarded(10));

        frames.on_packet_forwarded(10 + WINDOW_SIZE as FullFrameNumber);
        assert!(!frames.at_least_one_packet_forwarded(10));
        assert!(frames.at_least_one_packet_forwarded(10 + WINDOW_SIZE as FullFrameNumber));
    }

    #[test]
    fn test_large_jump_clears_window() {
        let mut frames = FrameDeliveryTracker::new();
        frames.on_packet_forwarded(10);
        frames.on_packet_forwarded(11);

        let jump = 11 + 10 * WINDOW_SIZE as FullFrameNumber;
        frames.on_packet_forwarded(jump);
        assert!(frames.at_least_one_packet_forwarded(jump));
        for age in 1..WINDOW_SIZE as FullFrameNumber {
            assert!(!frames.at_least_one_packet_forwarded(jump - age));
        }
    }

    #[test]
    fn test_update_older_than_window_is_ignored() {
        let mut frames = FrameDeliveryTracker::new();
        let newest = 10 + WINDOW_SIZE as FullFrameNumber;
        frames.on_packet_forwarded(newest);

        frames.on_packet_forwarded(10);
        assert!(!frames.at_least_one_packet_forwarded(10));
        assert!(frames.at_least_one_packet_forwarded(newest));

        // A frame within the window is unaffected by the ignored update.
        frames.on_packet_forwarded(newest - 1);
        assert!(frames.at_least_one_packet_forwarded(newest - 1));
    }
}
