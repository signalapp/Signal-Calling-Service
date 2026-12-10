//
// Copyright 2026 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only
//

/// A window over the `64 * WORDS` most recent values of a counter that only moves forward,
/// such as a frame number or a seqnum, holding `PLANES` independent bits for each value.
///
/// The bits are kept in ring buffers indexed by `value % (64 * WORDS)`. Moving the window
/// forward only clears the slots of the values it moves over, so each update takes constant
/// time, regardless of the size of the window.
#[derive(Debug)]
pub struct SlidingBitWindow<const WORDS: usize, const PLANES: usize> {
    newest: Option<u64>,
    planes: [[u64; WORDS]; PLANES],
}

impl<const WORDS: usize, const PLANES: usize> Default for SlidingBitWindow<WORDS, PLANES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize, const PLANES: usize> SlidingBitWindow<WORDS, PLANES> {
    /// Number of values the window covers.
    pub const SIZE: usize = 64 * WORDS;

    pub const fn new() -> Self {
        Self {
            newest: None,
            planes: [[0; WORDS]; PLANES],
        }
    }

    /// Returns the newest value the window covers, if any.
    pub fn newest(&self) -> Option<u64> {
        self.newest
    }

    /// Moves the window forward if the given value is newer than any seen so far. The values
    /// it moves over start out with all of their bits cleared.
    pub fn advance_to(&mut self, value: u64) {
        if let Some(newest) = self.newest {
            if value > newest {
                let delta = value - newest;
                if delta >= Self::SIZE as u64 {
                    self.planes = [[0; WORDS]; PLANES];
                } else {
                    let first = Self::slot(newest + 1);
                    for plane in &mut self.planes {
                        Self::clear_slots(plane, first, delta as usize);
                    }
                }
                self.newest = Some(value);
            }
        } else {
            self.newest = Some(value);
        }
    }

    /// Returns `true` if the given value is within the window.
    pub fn contains(&self, value: u64) -> bool {
        self.newest
            .and_then(|newest| newest.checked_sub(value))
            .is_some_and(|age| age < Self::SIZE as u64)
    }

    /// Sets the given value's bit in the given plane. Values outside the window are ignored.
    pub fn set(&mut self, plane: usize, value: u64) {
        if self.contains(value) {
            let slot = Self::slot(value);
            self.planes[plane][slot / 64] |= 1 << (slot % 64);
        }
    }

    /// Returns the given value's bit in the given plane. Values outside the window are not
    /// set.
    pub fn get(&self, plane: usize, value: u64) -> bool {
        self.contains(value) && {
            let slot = Self::slot(value);
            self.planes[plane][slot / 64] & (1 << (slot % 64)) != 0
        }
    }

    /// Returns the number of values newer than the given value whose bit is set in the given
    /// plane, or `None` if the given value is outside the window.
    pub fn count_newer(&self, plane: usize, value: u64) -> Option<usize> {
        let newest = self.newest?;
        if !self.contains(value) {
            return None;
        }
        let count = (newest - value) as usize;
        Some(Self::count_slots(
            &self.planes[plane],
            Self::slot(value + 1),
            count,
        ))
    }

    fn slot(value: u64) -> usize {
        (value % Self::SIZE as u64) as usize
    }

    /// Calls `f` with each word index and mask covering `count` slots starting at `first`,
    /// wrapping around the end of the ring.
    fn for_each_word(first: usize, count: usize, mut f: impl FnMut(usize, u64)) {
        let mut slot = first;
        let mut remaining = count;
        while remaining > 0 {
            let bit = slot % 64;
            let n = remaining.min(64 - bit);
            let mask = if n == 64 {
                u64::MAX
            } else {
                ((1 << n) - 1) << bit
            };
            f(slot / 64, mask);
            remaining -= n;
            slot = (slot + n) % Self::SIZE;
        }
    }

    fn clear_slots(plane: &mut [u64; WORDS], first: usize, count: usize) {
        Self::for_each_word(first, count, |word, mask| plane[word] &= !mask);
    }

    fn count_slots(plane: &[u64; WORDS], first: usize, count: usize) -> usize {
        let mut ones = 0;
        Self::for_each_word(first, count, |word, mask| {
            ones += (plane[word] & mask).count_ones() as usize
        });
        ones
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    type Window = SlidingBitWindow<2, 2>;
    const SIZE: u64 = Window::SIZE as u64;

    #[test]
    fn test_empty_window() {
        let window = Window::new();
        assert_eq!(window.newest(), None);
        assert!(!window.contains(0));
        assert!(!window.get(0, 0));
        assert_eq!(window.count_newer(0, 0), None);
    }

    #[test]
    fn test_planes_are_independent() {
        let mut window = Window::new();
        window.advance_to(10);
        window.set(0, 10);
        assert!(window.get(0, 10));
        assert!(!window.get(1, 10));
    }

    #[test]
    fn test_window_bounds() {
        let mut window = Window::new();
        window.advance_to(1000);
        assert!(window.contains(1000));
        assert!(window.contains(1000 - SIZE + 1));
        assert!(!window.contains(1000 - SIZE));
        assert!(!window.contains(1001));

        // Outside the window: ignored.
        window.set(0, 1000 - SIZE);
        window.set(0, 1001);
        assert!(!window.get(0, 1000 - SIZE));
        assert!(!window.get(0, 1001));
    }

    #[test]
    fn test_advancing_clears_reused_slots() {
        let mut window = Window::new();
        window.advance_to(10);
        window.set(0, 10);

        // Slot 10 is reused for 10 + SIZE.
        window.advance_to(10 + SIZE);
        assert!(!window.get(0, 10));
        assert!(!window.get(0, 10 + SIZE));

        // Moving backwards does nothing.
        window.advance_to(5);
        assert_eq!(window.newest(), Some(10 + SIZE));
    }

    #[test]
    fn test_count_newer() {
        let mut window = Window::new();
        window.advance_to(200);
        for value in [100, 150, 151, 200] {
            window.set(0, value);
        }
        assert_eq!(window.count_newer(0, 99), Some(4));
        assert_eq!(window.count_newer(0, 100), Some(3));
        assert_eq!(window.count_newer(0, 151), Some(1));
        assert_eq!(window.count_newer(0, 200), Some(0));
        assert_eq!(window.count_newer(0, 200 - SIZE), None);
    }

    /// Checks the window against a map of every value's bits, over random advances and sets
    /// that wrap around the ring many times.
    #[test]
    fn test_matches_model() {
        let mut rng_state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next_random = move || {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state
        };

        let mut window = Window::new();
        let mut model: BTreeMap<u64, [bool; 2]> = BTreeMap::new();
        let mut newest = 0;
        window.advance_to(newest);

        for _ in 0..20_000 {
            match next_random() % 10 {
                // Mostly small steps, sometimes large jumps.
                0..4 => newest += 1,
                4 => newest += next_random() % (2 * SIZE),
                // Set a bit for a value within, or just outside, the window.
                _ => {
                    let value = newest.saturating_sub(next_random() % (SIZE + 8));
                    let plane = (next_random() % 2) as usize;
                    window.set(plane, value);
                    if newest - value < SIZE {
                        model.entry(value).or_default()[plane] = true;
                    }
                }
            }
            window.advance_to(newest);
            model.retain(|value, _| newest - value < SIZE);

            let probe = newest.saturating_sub(next_random() % SIZE);
            for plane in 0..2 {
                let expected = model.get(&probe).is_some_and(|bits| bits[plane]);
                assert_eq!(window.get(plane, probe), expected);
                let expected_newer = model
                    .range(probe + 1..)
                    .filter(|(_, bits)| bits[plane])
                    .count();
                assert_eq!(window.count_newer(plane, probe), Some(expected_newer));
            }
        }
    }
}
