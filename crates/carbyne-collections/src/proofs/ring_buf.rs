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

    fn check(&self) {
        assert!(self.ring.len() == self.queue.len());
        assert!(self.ring.remaining() == self.cap - self.queue.len());
        for i in 0..CAP {
            let expect = (i < self.queue.len()).then(|| self.queue.log[self.queue.popped + i]);
            assert!(self.ring.get(i).copied() == expect);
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
            m.check();
        }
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
                let took = m.ring.enqueue_copied(&src[..any_len()]);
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
