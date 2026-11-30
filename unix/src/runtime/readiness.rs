use alloc::vec::Vec;

use crate::OpenDescriptionToken;

/// Monotonic per-direction activity counters sampled from a descriptor before
/// probing its readiness mask, used by edge-triggered (`EPOLLET`) interests to
/// distinguish new arrivals or newly freed capacity from an undrained level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadinessEpoch {
    pub read: u64,
    pub write: u64,
}

/// One readiness observation of a registered descriptor.
///
/// `read_ready` and `write_ready` tell [`Epoll`] which directions of `epoch`
/// apply to `events` without coupling `helios-unix` to ABI-specific event bit
/// numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadinessSample {
    pub events: u32,
    pub read_ready: bool,
    pub write_ready: bool,
    pub epoch: ReadinessEpoch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interest<Data> {
    pub fd: i32,
    pub description: OpenDescriptionToken,
    pub events: u32,
    pub data: Data,
    pub one_shot: bool,
    pub edge_triggered: bool,
}

/// Registration state, owned and mutated by one process task. The adapter
/// translates ABI flags and supplies readiness and wake sources.
#[derive(Clone)]
pub struct InterestSet<Data> {
    pub interests: Vec<Interest<Data>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InterestError {
    #[error("descriptor already registered")]
    Exists,
    #[error("descriptor is not registered")]
    NotFound,
}

impl<Data> InterestSet<Data> {
    pub fn add(&mut self, interest: Interest<Data>) -> Result<(), InterestError> {
        self.interests.retain(|entry| entry.description.is_alive());
        if self
            .interests
            .iter()
            .any(|entry| entry.fd == interest.fd && entry.description == interest.description)
        {
            return Err(InterestError::Exists);
        }
        self.interests.push(interest);
        Ok(())
    }

    pub fn modify(&mut self, interest: Interest<Data>) -> Result<(), InterestError> {
        self.interests.retain(|entry| entry.description.is_alive());
        let entry = self
            .interests
            .iter_mut()
            .find(|entry| entry.fd == interest.fd && entry.description == interest.description)
            .ok_or(InterestError::NotFound)?;
        *entry = interest;
        Ok(())
    }

    pub fn remove(
        &mut self,
        fd: i32,
        description: &OpenDescriptionToken,
    ) -> Result<(), InterestError> {
        self.interests.retain(|entry| entry.description.is_alive());
        let index = self
            .interests
            .iter()
            .position(|entry| entry.fd == fd && &entry.description == description)
            .ok_or(InterestError::NotFound)?;
        self.interests.remove(index);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EdgeState {
    reported_mask: u32,
    last_epoch: Option<ReadinessEpoch>,
}

struct Registration<Data> {
    interest: Interest<Data>,
    disabled: bool,
    edge: EdgeState,
}

struct EpollState<Data> {
    registrations: Vec<Registration<Data>>,
}

impl<Data> EpollState<Data> {
    fn prune_dead(&mut self) {
        self.registrations
            .retain(|entry| entry.interest.description.is_alive());
    }

    fn find_mut(
        &mut self,
        fd: i32,
        description: &OpenDescriptionToken,
    ) -> Option<&mut Registration<Data>> {
        self.registrations
            .iter_mut()
            .find(|entry| entry.interest.fd == fd && &entry.interest.description == description)
    }
}

/// Shared epoll object. Duplicating a descriptor shares registration state.
///
/// # Concurrency contract
///
/// Every operation takes one bounded task-context `spin::Mutex`, never held
/// across `.await` or resource probes. Registrations are keyed by
/// `(fd, OpenDescriptionToken)` so closing the last descriptor for an open
/// file description invalidates its registration immediately and prevents a
/// later descriptor reusing the same number from inheriting it.
#[derive(Clone)]
pub struct Epoll<Data> {
    state: alloc::sync::Arc<spin::Mutex<EpollState<Data>>>,
}

impl<Data> Default for Epoll<Data> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Data> Epoll<Data> {
    pub fn new() -> Self {
        Self {
            state: alloc::sync::Arc::new(spin::Mutex::new(EpollState {
                registrations: Vec::new(),
            })),
        }
    }

    pub fn same_object(&self, other: &Self) -> bool {
        alloc::sync::Arc::ptr_eq(&self.state, &other.state)
    }

    pub fn add(&self, interest: Interest<Data>) -> Result<(), InterestError> {
        let mut state = self.state.lock();
        state.prune_dead();
        if state.registrations.iter().any(|entry| {
            entry.interest.fd == interest.fd && entry.interest.description == interest.description
        }) {
            return Err(InterestError::Exists);
        }
        state.registrations.push(Registration {
            interest,
            disabled: false,
            edge: EdgeState::default(),
        });
        Ok(())
    }

    pub fn modify(&self, interest: Interest<Data>) -> Result<(), InterestError> {
        let mut state = self.state.lock();
        state.prune_dead();
        let entry = state
            .find_mut(interest.fd, &interest.description)
            .ok_or(InterestError::NotFound)?;
        entry.interest = interest;
        entry.disabled = false;
        entry.edge = EdgeState::default();
        Ok(())
    }

    pub fn remove(&self, fd: i32, description: &OpenDescriptionToken) -> Result<(), InterestError> {
        let mut state = self.state.lock();
        state.prune_dead();
        let index = state
            .registrations
            .iter()
            .position(|entry| entry.interest.fd == fd && &entry.interest.description == description)
            .ok_or(InterestError::NotFound)?;
        state.registrations.remove(index);
        Ok(())
    }

    /// Evaluates whether an edge-triggered registration should deliver
    /// `sample.events`.
    ///
    /// Clears any previously reported bits that have dropped back to non-ready
    /// so a later re-assertion triggers a fresh edge. Does not mark newly
    /// deliverable bits as reported until [`Self::delivered`] commits the
    /// delivery, so a truncated `maxevents` batch or faulting write never
    /// drops an edge.
    pub fn check_edge(
        &self,
        fd: i32,
        description: &OpenDescriptionToken,
        sample: ReadinessSample,
    ) -> u32 {
        let mut state = self.state.lock();
        state.prune_dead();
        let Some(entry) = state.find_mut(fd, description) else {
            return 0;
        };
        if entry.disabled {
            return 0;
        }
        if !entry.interest.edge_triggered {
            return sample.events;
        }
        if sample.events == 0 {
            entry.edge.reported_mask = 0;
            entry.edge.last_epoch = Some(sample.epoch);
            return 0;
        }
        entry.edge.reported_mask &= sample.events;
        let new_bits = sample.events & !entry.edge.reported_mask;
        let epoch_advanced = match entry.edge.last_epoch {
            None => true,
            Some(prev) => {
                (sample.read_ready && sample.epoch.read != prev.read)
                    || (sample.write_ready && sample.epoch.write != prev.write)
            }
        };
        if new_bits != 0 || epoch_advanced {
            sample.events
        } else {
            0
        }
    }

    /// Commits delivery of `sample` for `(fd, description)`, disarming
    /// `EPOLLONESHOT` interests and recording the reported edge state for
    /// `EPOLLET` interests.
    pub fn delivered(&self, fd: i32, description: &OpenDescriptionToken, sample: ReadinessSample) {
        let mut state = self.state.lock();
        state.prune_dead();
        let Some(entry) = state.find_mut(fd, description) else {
            return;
        };
        if entry.interest.one_shot {
            entry.disabled = true;
        }
        if entry.interest.edge_triggered {
            entry.edge.reported_mask = sample.events;
            entry.edge.last_epoch = Some(sample.epoch);
        }
    }
}

impl<Data: Clone> Epoll<Data> {
    /// All live registrations, including disabled one-shot entries, for graph
    /// checks.
    pub fn registrations(&self) -> Vec<Interest<Data>> {
        let mut state = self.state.lock();
        state.prune_dead();
        state
            .registrations
            .iter()
            .map(|entry| entry.interest.clone())
            .collect()
    }

    /// All live, enabled registrations.
    pub fn interests(&self) -> Vec<Interest<Data>> {
        let mut state = self.state.lock();
        state.prune_dead();
        state
            .registrations
            .iter()
            .filter(|entry| !entry.disabled)
            .map(|entry| entry.interest.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Epoll, Interest, InterestError, ReadinessEpoch, ReadinessSample};
    use crate::OpenDescription;

    const READ: u32 = 1 << 0;
    const WRITE: u32 = 1 << 1;

    #[test]
    fn one_shot_remains_registered_and_modify_rearms_shared_object() {
        let epoll = Epoll::new();
        let duplicate = epoll.clone();
        let desc = OpenDescription::new();
        let token = desc.token();
        let interest = Interest {
            fd: 7,
            description: token.clone(),
            events: READ,
            data: 123,
            one_shot: true,
            edge_triggered: false,
        };
        epoll.add(interest.clone()).unwrap();
        duplicate.delivered(
            7,
            &token,
            ReadinessSample {
                events: READ,
                read_ready: true,
                write_ready: false,
                epoch: ReadinessEpoch::default(),
            },
        );
        assert!(epoll.interests().is_empty());
        assert_eq!(epoll.registrations(), alloc::vec![interest.clone()]);
        assert_eq!(epoll.add(interest.clone()), Err(InterestError::Exists));
        duplicate
            .modify(Interest {
                data: 456,
                ..interest
            })
            .unwrap();
        assert_eq!(epoll.interests()[0].data, 456);
        epoll.remove(7, &token).unwrap();
        assert!(duplicate.interests().is_empty());
    }

    #[test]
    fn dropping_open_description_prunes_registration_and_allows_fd_reuse() {
        let epoll = Epoll::new();
        let first = OpenDescription::new();
        let first_token = first.token();
        epoll
            .add(Interest {
                fd: 5,
                description: first_token.clone(),
                events: READ,
                data: 100,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        assert_eq!(epoll.interests().len(), 1);

        drop(first);
        assert!(!first_token.is_alive());
        assert!(epoll.interests().is_empty());
        assert!(epoll.registrations().is_empty());

        let second = OpenDescription::new();
        let second_token = second.token();
        assert_eq!(epoll.remove(5, &second_token), Err(InterestError::NotFound));
        epoll
            .add(Interest {
                fd: 5,
                description: second_token,
                events: READ,
                data: 200,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        let interests = epoll.interests();
        assert_eq!(interests.len(), 1);
        assert_eq!(interests[0].data, 200);
    }

    #[test]
    fn duplicate_description_survives_fd_reuse_until_last_handle_closes() {
        let epoll = Epoll::new();
        let original = OpenDescription::new();
        let dup = original.clone();
        let orig_token = original.token();
        epoll
            .add(Interest {
                fd: 5,
                description: orig_token.clone(),
                events: READ,
                data: 111,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();

        // Close original slot while `dup` remains open, then reuse fd 5.
        drop(original);
        assert!(orig_token.is_alive());

        let reused = OpenDescription::new();
        let reused_token = reused.token();
        epoll
            .add(Interest {
                fd: 5,
                description: reused_token.clone(),
                events: READ,
                data: 222,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        assert_eq!(epoll.interests().len(), 2);

        // Dropping the last handle to the original open file description drops
        // only the original registration.
        drop(dup);
        let remaining = epoll.interests();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].data, 222);
        assert_eq!(remaining[0].description, reused_token);
    }

    #[test]
    fn edge_triggered_suppresses_undrained_level_and_rearms_on_edge_epoch_or_mod() {
        let epoll = Epoll::new();
        let desc = OpenDescription::new();
        let token = desc.token();
        let interest = Interest {
            fd: 9,
            description: token.clone(),
            events: READ,
            data: 77,
            one_shot: false,
            edge_triggered: true,
        };
        epoll.add(interest.clone()).unwrap();

        // First ready observation delivers.
        let s1 = ReadinessSample {
            events: READ,
            read_ready: true,
            write_ready: false,
            epoch: ReadinessEpoch { read: 1, write: 0 },
        };
        assert_eq!(epoll.check_edge(9, &token, s1), READ);
        epoll.delivered(9, &token, s1);

        // Undrained at same epoch is suppressed, even if unrelated write epoch moves.
        let s2 = ReadinessSample {
            events: READ,
            read_ready: true,
            write_ready: false,
            epoch: ReadinessEpoch { read: 1, write: 5 },
        };
        assert_eq!(epoll.check_edge(9, &token, s2), 0);

        // New arrival advances read epoch while still undrained -> delivers.
        let s3 = ReadinessSample {
            events: READ,
            read_ready: true,
            write_ready: false,
            epoch: ReadinessEpoch { read: 2, write: 5 },
        };
        assert_eq!(epoll.check_edge(9, &token, s3), READ);
        epoll.delivered(9, &token, s3);
        assert_eq!(epoll.check_edge(9, &token, s3), 0);

        // Draining to non-ready clears reported mask so next readiness triggers
        // even without an epoch bump (e.g. polled network sockets).
        let empty = ReadinessSample {
            events: 0,
            read_ready: false,
            write_ready: false,
            epoch: ReadinessEpoch { read: 2, write: 5 },
        };
        assert_eq!(epoll.check_edge(9, &token, empty), 0);
        assert_eq!(epoll.check_edge(9, &token, s3), READ);
        epoll.delivered(9, &token, s3);
        assert_eq!(epoll.check_edge(9, &token, s3), 0);

        // EPOLL_CTL_MOD re-arms an undrained edge-triggered registration.
        epoll
            .modify(Interest {
                events: READ | WRITE,
                ..interest
            })
            .unwrap();
        assert_eq!(epoll.check_edge(9, &token, s3), READ);
    }
}
