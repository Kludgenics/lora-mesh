//! Bounded next-hop hints; they are not authenticated identities.
use crate::{Error, BROADCAST};
#[derive(Clone, Copy)]
struct Route {
    destination: u32,
    via: u8,
    expires: u64,
}
pub struct RouteTable<const N: usize> {
    entries: [Option<Route>; N],
}
impl<const N: usize> Default for RouteTable<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> RouteTable<N> {
    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }
    pub fn reset(&mut self) {
        self.entries = [None; N];
    }
    pub fn set(
        &mut self,
        now_ms: u64,
        destination: u32,
        via: u8,
        ttl_ms: u32,
    ) -> Result<(), Error> {
        if destination == BROADCAST || via == 0 || ttl_ms == 0 {
            return Err(Error::InvalidRoute);
        }
        let pos = self
            .entries
            .iter()
            .position(|e| e.is_some_and(|r| r.destination == destination))
            .or_else(|| {
                self.entries
                    .iter()
                    .position(|e| e.is_none_or(|r| r.expires <= now_ms))
            })
            .ok_or(Error::Full)?;
        self.entries[pos] = Some(Route {
            destination,
            via,
            expires: now_ms.saturating_add(u64::from(ttl_ms)),
        });
        Ok(())
    }
    pub fn lookup(&self, now_ms: u64, destination: u32, previous_relay: u8) -> Option<u8> {
        self.entries
            .iter()
            .flatten()
            .find(|r| r.destination == destination && r.expires > now_ms && r.via != previous_relay)
            .map(|r| r.via)
    }
    pub fn remove(&mut self, destination: u32) -> bool {
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|e| e.is_some_and(|r| r.destination == destination))
        {
            *slot = None;
            true
        } else {
            false
        }
    }
}
