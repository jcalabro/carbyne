//! Merges identical lookups that run at the same time, so a burst of them sends one query.
//!
//! The first lookup of a name leads. Later ones follow it and take a copy of its answer. When a
//! leader is dropped early, its followers wake and one of them leads instead.

use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use carbyne_alloc::{AllocError, Arena};
use carbyne_collections::{InlineVec, SlotKey, SlotMap};
use carbyne_net::{DnsName, DnsRecordType, IpAddr};

use crate::cache::{DnsCacheKey, MAX_CACHED_IPS};
use crate::resolver::DnsError;

/// What a lookup ended with. NXDOMAIN and NODATA are errors.
pub(crate) type Answer = Result<InlineVec<IpAddr, MAX_CACHED_IPS>, DnsError>;

#[allow(clippy::large_enum_variant)]
enum Follower {
    Waiting {
        flight: usize,
        waker: Option<Waker>,
    },
    /// Holds nothing when the leader was dropped before it had an answer.
    Done(Option<Answer>),
}

struct Table<'a> {
    /// What each leader is looking up, and in which generation of nameservers.
    flights: &'a mut [Option<(DnsCacheKey, u32)>],
    followers: SlotMap<'a, Follower>,
}

pub(crate) struct Flights<'a> {
    table: RefCell<Table<'a>>,
}

pub(crate) enum Role<'t, 'a> {
    Lead(Lead<'t, 'a>),
    Follow(Follow<'t, 'a>),
}

impl<'a> Flights<'a> {
    pub(crate) fn new_in(
        arena: &mut Arena<'a>,
        max_flights: u32,
        max_followers: u32,
    ) -> Result<Self, AllocError> {
        let flights = arena.alloc_with(max_flights as usize, |_| None)?;
        let followers = SlotMap::new_in(arena, max_followers)?;
        Ok(Self {
            table: RefCell::new(Table { flights, followers }),
        })
    }

    /// Follows the lookup of `(name, qtype)` under way that asks the same `generation` of
    /// nameservers, if there is one and a follower slot is free. Otherwise the caller leads.
    pub(crate) fn join(
        &self,
        name: &DnsName,
        qtype: DnsRecordType,
        generation: u32,
    ) -> Role<'_, 'a> {
        let key = (DnsCacheKey::new(name, qtype), generation);
        let mut table = self.table.borrow_mut();
        let Table { flights, followers } = &mut *table;
        if let Some(flight) = flights.iter().position(|f| f.as_ref() == Some(&key)) {
            let waiting = Follower::Waiting {
                flight,
                waker: None,
            };
            if let Ok(slot) = followers.try_insert(waiting) {
                return Role::Follow(Follow {
                    flights: self,
                    slot,
                });
            }
        }

        let flight = flights.iter().position(Option::is_none);
        if let Some(entry) = flight.and_then(|i| flights.get_mut(i)) {
            *entry = Some(key);
        }

        Role::Lead(Lead {
            flights: self,
            flight,
        })
    }

    /// Leads without letting others follow.
    pub(crate) const fn alone(&self) -> Lead<'_, 'a> {
        Lead {
            flights: self,
            flight: None,
        }
    }
}

/// Duty to look a name up and [`Self::land`] the answer.
pub(crate) struct Lead<'t, 'a> {
    flights: &'t Flights<'a>,
    /// `None` when nobody can follow this lookup.
    flight: Option<usize>,
}

impl Lead<'_, '_> {
    /// Gives `answer` to every follower.
    pub(crate) fn land(mut self, answer: &Answer) {
        self.finish(Some(answer));
    }

    fn finish(&mut self, answer: Option<&Answer>) {
        let Some(landed) = self.flight.take() else {
            return;
        };

        let mut table = self.flights.table.borrow_mut();
        if let Some(entry) = table.flights.get_mut(landed) {
            *entry = None;
        }

        for (_, follower) in &mut table.followers {
            if let Follower::Waiting { flight, waker } = follower
                && *flight == landed
            {
                let waker = waker.take();
                *follower = Follower::Done(answer.cloned());
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
        }
    }
}

impl Drop for Lead<'_, '_> {
    fn drop(&mut self) {
        self.finish(None);
    }
}

/// Waits for the leader's answer, or for `None` if the leader is dropped first.
pub(crate) struct Follow<'t, 'a> {
    flights: &'t Flights<'a>,
    slot: SlotKey,
}

impl Future for Follow<'_, '_> {
    type Output = Option<Answer>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut table = self.flights.table.borrow_mut();
        match table.followers.get_mut(self.slot) {
            Some(Follower::Waiting { waker, .. }) => {
                *waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Some(Follower::Done(answer)) => Poll::Ready(answer.take()),
            None => Poll::Ready(None),
        }
    }
}

impl Drop for Follow<'_, '_> {
    fn drop(&mut self) {
        let _ = self.flights.table.borrow_mut().followers.remove(self.slot);
    }
}
