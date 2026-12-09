use core::cell::Cell;
use core::mem::MaybeUninit;

use crate::RingBuf;

const CAP: usize = 4;

// More pushes than any harness makes.
const LOG: usize = 12;

/// The reference: every value ever pushed, in order. The queue is `log[popped..pushed]`.
/// Nothing moves on a pop, which keeps the solver fast.
struct Queue {
    log: [u8; LOG],
    pushed: usize,
    popped: usize,
}

impl Queue {
    const fn len(&self) -> usize {
        self.pushed - self.popped
    }

    fn push(&mut self, value: u8) {
        self.log[self.pushed] = value;
        self.pushed += 1;
    }

    fn pop(&mut self) -> Option<u8> {
        if self.len() == 0 {
            return None;
        }
        self.popped += 1;
        Some(self.log[self.popped - 1])
    }
}

fn any_len() -> usize {
    let n: usize = kani::any();
    kani::assume(n <= CAP);
    n
}

/// A ring of any capacity up to `CAP`, started just below the point where its counters
/// overflow `usize`, next to its reference queue.
struct Model<'a> {
    ring: RingBuf<'a, u8>,
    queue: Queue,
    cap: usize,
}

impl Model<'_> {
    fn push(&mut self) {
        let value: u8 = kani::any();
        let pushed = self.ring.try_push(value).is_ok();
        assert!(pushed == (self.queue.len() < self.cap));
        if pushed {
            self.queue.push(value);
        }
    }

    fn expect(&self, i: usize) -> Option<u8> {
        (i < self.queue.len()).then(|| self.queue.log[self.queue.popped + i])
    }

    fn check(&self) {
        let len = self.queue.len();
        assert!(self.ring.len() == len && self.ring.capacity() == self.cap);
        assert!(self.ring.remaining() == self.cap - len);
        assert!(self.ring.is_empty() == (len == 0) && self.ring.is_full() == (len == self.cap));
        assert!(self.ring.front().copied() == self.expect(0));
        assert!(self.ring.back().copied() == self.expect(len.wrapping_sub(1)));
        for i in 0..CAP {
            assert!(self.ring.get(i).copied() == self.expect(i));
        }

        // The two slices, end to end, are the queue.
        let (first, second) = self.ring.as_slices();
        assert!(first.len() + second.len() == len);
        let i: usize = kani::any();
        if i < len {
            let at = if i < first.len() {
                first[i]
            } else {
                second[i - first.len()]
            };
            assert!(Some(at) == self.expect(i));
        }
    }
}

fn with_ring(body: impl FnOnce(Model<'_>)) {
    let cap: usize = kani::any();
    kani::assume(cap <= CAP && (cap == 0 || cap.is_power_of_two()));
    let mut slots = [MaybeUninit::<u8>::uninit(); CAP];
    let mut ring = RingBuf::from_uninit_slice(&mut slots[..cap]).unwrap();
    // An arbitrary 64-bit cursor is slow to solve. These nine cover every offset into the
    // buffer, and the counters overflow `usize` within a few pushes.
    let below_wrap: usize = kani::any();
    kani::assume(below_wrap <= 2 * CAP);
    assert!(ring.__set_empty_cursor(0usize.wrapping_sub(below_wrap)));
    body(Model {
        ring,
        queue: Queue {
            log: [0; LOG],
            pushed: 0,
            popped: 0,
        },
        cap,
    });
}

/// Any six pushes and pops match the reference queue.
#[kani::proof]
#[kani::unwind(7)]
fn ring_buf_push_pop() {
    with_ring(|mut m| {
        for _ in 0..6 {
            if kani::any() {
                m.push();
            } else {
                assert!(m.ring.pop() == m.queue.pop());
            }
        }
        // A pop on an empty ring changes nothing, so six steps also cover every shorter run.
        m.check();
    });
}

/// From any fill level, so from any state a ring can be in, each batch operation matches
/// the reference queue.
#[kani::proof]
#[kani::unwind(5)]
fn ring_buf_batch() {
    with_ring(|mut m| {
        for _ in 0..any_len() {
            m.push();
        }

        match kani::any::<u8>() {
            0 => {
                let src: [u8; CAP] = kani::any();
                let want = any_len();
                let room = m.cap - m.queue.len();
                let took = if kani::any() {
                    let took = m.ring.enqueue_copied(&src[..want]);
                    assert!(took == want.min(room));
                    took
                } else {
                    let all = m.ring.try_enqueue_copied(&src[..want]).is_ok();
                    assert!(all == (want <= room));
                    if all { want } else { 0 }
                };
                for value in &src[..took] {
                    m.queue.push(*value);
                }
            }
            1 => {
                let mut dst = [0u8; CAP];
                let want = any_len();
                let got = m.ring.dequeue_copied(&mut dst[..want]);
                assert!(got == want.min(m.queue.len()));
                for value in &dst[..got] {
                    assert!(Some(*value) == m.queue.pop());
                }
            }
            2 => {
                let mut dst = [MaybeUninit::<u8>::uninit(); CAP];
                let want = any_len();
                let got = m.ring.dequeue_uninit(&mut dst[..want]);
                assert!(got.len() == want.min(m.queue.len()));
                for value in got {
                    assert!(Some(*value) == m.queue.pop());
                }
            }
            _ => {
                let want: usize = kani::any();
                let got = m.ring.consume_front(want);
                assert!(got == want.min(m.queue.len()));
                for _ in 0..got {
                    let _ = m.queue.pop();
                }
            }
        }
        m.check();
    });
}

/// From any fill level, a write through each mutable view lands on the right element, and
/// a write into the spare space becomes the new back of the queue.
#[kani::proof]
#[kani::unwind(5)]
#[allow(unsafe_code)]
fn ring_buf_mut_views() {
    with_ring(|mut m| {
        for _ in 0..any_len() {
            m.push();
        }
        let len = m.queue.len();
        let i: usize = kani::any();
        let value: u8 = kani::any();

        match kani::any::<u8>() {
            0 => {
                let slot = m.ring.get_mut(i);
                assert!(slot.is_some() == (i < len));
                if let Some(slot) = slot {
                    *slot = value;
                    m.queue.log[m.queue.popped + i] = value;
                }
            }
            1 => {
                let (first, second) = m.ring.as_mut_slices();
                assert!(first.len() + second.len() == len);
                if i < len {
                    let split = first.len();
                    *(if i < split {
                        &mut first[i]
                    } else {
                        &mut second[i - split]
                    }) = value;
                    m.queue.log[m.queue.popped + i] = value;
                }
            }
            2 => {
                let other: u8 = kani::any();
                assert!(m.ring.front_mut().is_some() == (len > 0));
                assert!(m.ring.back_mut().is_some() == (len > 0));
                if let Some(front) = m.ring.front_mut() {
                    *front = value;
                    m.queue.log[m.queue.popped] = value;
                }
                if let Some(back) = m.ring.back_mut() {
                    *back = other;
                    m.queue.log[m.queue.pushed - 1] = other;
                }
            }
            3 => {
                let (first, second) = m.ring.spare_slices_mut();
                assert!(first.len() + second.len() == m.cap - len);
                let filled = usize::from(!first.is_empty());
                if let Some(slot) = first.first_mut() {
                    let _ = slot.write(value);
                }
                // SAFETY: `filled` spare slots were just written.
                unsafe {
                    m.ring.advance_tail(filled);
                }
                if filled == 1 {
                    m.queue.push(value);
                }
            }
            _ => {
                let frame = any_len();
                let wrote = m.ring.try_write_contiguous_init(frame, |dst| {
                    for byte in dst.iter_mut() {
                        let _ = byte.write(value);
                    }
                    // SAFETY: Every byte was just written.
                    unsafe { dst.assume_init_ref() }
                });
                if wrote.is_some() {
                    for _ in 0..frame {
                        m.queue.push(value);
                    }
                }
            }
        }
        m.check();
    });
}

/// An element that records its drop, and fails the proof if dropped twice.
struct Tracked<'a> {
    id: usize,
    dropped: &'a [Cell<bool>; CAP],
}

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        assert!(!self.dropped[self.id].replace(true));
    }
}

/// `consume_front`, `clear` and dropping the ring run each element's destructor exactly
/// once, front first, at any wrap position.
#[kani::proof]
#[kani::unwind(5)]
fn ring_buf_drops_each_once() {
    let dropped = [const { Cell::new(false) }; CAP];
    let below_wrap: usize = kani::any();
    kani::assume(below_wrap <= 2 * CAP);
    let mut slots = [const { MaybeUninit::<Tracked<'_>>::uninit() }; CAP];
    let mut ring = RingBuf::from_uninit_slice(&mut slots).unwrap();
    assert!(ring.__set_empty_cursor(0usize.wrapping_sub(below_wrap)));

    let pushed = any_len();
    for id in 0..pushed {
        let full = ring.try_push(Tracked {
            id,
            dropped: &dropped,
        });
        assert!(full.is_ok());
    }

    let want: usize = kani::any();
    let consumed = ring.consume_front(want);
    assert!(consumed == want.min(pushed));
    for id in 0..CAP {
        assert!(dropped[id].get() == (id < consumed));
    }

    if kani::any() {
        ring.clear();
        assert!(ring.is_empty());
    } else {
        drop(ring);
    }
    for id in 0..CAP {
        assert!(dropped[id].get() == (id < pushed));
    }
}
