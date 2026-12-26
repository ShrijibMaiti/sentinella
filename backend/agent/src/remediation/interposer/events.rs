//! The handshakes that the shim saw, from the file `events` next to it, which it writes as in
//! `preload.c`: a count of handshakes, then a ring of slots, each a seqlock.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::time::Duration;

use rustls::NamedGroup;
use sentinella_types::event::HandshakeFailure;
use tracing::warn;

use super::Target;
use crate::remediation::proxy::Brokered;

pub const SLOTS: u64 = 4096;
const HEADER: usize = 64;
const SLOT: usize = 24;
pub const LEN: usize = HEADER + SLOTS as usize * SLOT;
/// Reads that a slot may stay half-written before it counts as lost, to a shim that died.
const PATIENCE: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    /// By policy: the client offered nothing post-quantum.
    Refused,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// As the service knows it; 0 if it did not say.
    pub port: u16,
    pub group: Option<NamedGroup>,
    pub outcome: Outcome,
    pub latency: Duration,
}

enum Slot {
    Ready(Seen),
    Writing,
    /// By a later handshake, before it could be read.
    Lost,
}

/// One shim's file, mapped.
pub struct Events {
    map: NonNull<u8>,
    /// The number of the next handshake to read.
    cursor: u64,
    waited: u32,
}

// SAFETY: the mapping is read-only, private to this value, and read only through atomics.
unsafe impl Send for Events {}

impl Drop for Events {
    fn drop(&mut self) {
        // SAFETY: mapped in `new` with this length, and not used after this.
        unsafe { libc::munmap(self.map.as_ptr().cast(), LEN) };
    }
}

impl Events {
    /// Starts after the handshakes that the file holds already.
    pub fn new(file: &File) -> io::Result<Self> {
        if file.metadata()?.len() != LEN as u64 {
            return Err(io::Error::other(
                "the shim's events file has the wrong length",
            ));
        }
        // SAFETY: a new mapping of a whole file of LEN bytes, which no other code knows of.
        let map = unsafe {
            let flags = libc::MAP_SHARED;
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ,
                flags,
                file.as_raw_fd(),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let map = NonNull::new(map.cast()).ok_or_else(io::Error::last_os_error)?;
        let mut events = Self {
            map,
            cursor: 0,
            waited: 0,
        };
        events.cursor = events.next();
        Ok(events)
    }

    fn at<T>(&self, offset: usize) -> &T {
        debug_assert!(offset + size_of::<T>() <= LEN && offset.is_multiple_of(align_of::<T>()));
        // SAFETY: within the mapping, aligned, and only ever an atomic of this size.
        unsafe { &*self.map.as_ptr().add(offset).cast::<T>() }
    }

    fn next(&self) -> u64 {
        self.at::<AtomicU64>(0).load(Ordering::Acquire)
    }

    /// What was written since the last read, and how many were lost.
    pub fn read(&mut self) -> (Vec<Seen>, u64) {
        let next = self.next();
        let (mut seen, mut lost) = (vec![], 0);
        // A new file.
        if next < self.cursor {
            self.cursor = next;
        }
        if next - self.cursor > SLOTS {
            lost += next - self.cursor - SLOTS;
            self.cursor = next - SLOTS;
        }
        while self.cursor < next {
            match self.slot(self.cursor) {
                Slot::Ready(one) => seen.push(one),
                Slot::Writing if self.waited < PATIENCE => {
                    self.waited += 1;
                    break;
                }
                Slot::Writing | Slot::Lost => lost += 1,
            }
            self.waited = 0;
            self.cursor += 1;
        }
        (seen, lost)
    }

    fn slot(&self, number: u64) -> Slot {
        let base = HEADER + (number % SLOTS) as usize * SLOT;
        let sequence = self.at::<AtomicU64>(base);
        let before = sequence.load(Ordering::Acquire);
        match before.cmp(&(number + 1)) {
            std::cmp::Ordering::Less => return Slot::Writing,
            std::cmp::Ordering::Greater => return Slot::Lost,
            std::cmp::Ordering::Equal => {}
        }
        let latency = self.at::<AtomicU32>(base + 8).load(Ordering::Relaxed);
        let port = self.at::<AtomicU16>(base + 12).load(Ordering::Relaxed);
        let group = self.at::<AtomicU16>(base + 14).load(Ordering::Relaxed);
        let outcome = self.at::<AtomicU8>(base + 16).load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        if sequence.load(Ordering::Relaxed) != before {
            return Slot::Lost;
        }
        let outcome = match outcome {
            1 => Outcome::Succeeded,
            2 => Outcome::Refused,
            3 => Outcome::Failed,
            _ => return Slot::Lost,
        };
        Slot::Ready(Seen {
            port,
            group: (group != 0).then(|| NamedGroup::from(group)),
            outcome,
            latency: Duration::from_micros(latency.into()),
        })
    }
}

struct Followed {
    target: Target,
    /// `None` until the file can be opened: the service may be down.
    events: Option<Events>,
    /// From the ports that the service knows to the ones its clients use.
    ports: HashMap<u16, u16>,
}

impl Followed {
    /// The port its clients use, unless it serves several: a lost slot does not say which.
    fn port(&self) -> Option<u16> {
        let mut ports = self.ports.values();
        let first = *ports.next()?;
        ports.all(|port| *port == first).then_some(first)
    }

    fn brokered(&self, seen: Seen) -> Option<Brokered> {
        Some(Brokered {
            port: *self.ports.get(&seen.port)?,
            failure: match seen.outcome {
                Outcome::Succeeded => None,
                Outcome::Refused => Some(HandshakeFailure::Refused),
                Outcome::Failed => Some(HandshakeFailure::Client),
            },
            group: seen.group,
            // The shim cannot tell.
            sigalg: None,
            latency: seen.latency,
        })
    }
}

/// Handshakes that took place but were overwritten before they could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lost {
    /// The port the service's clients use, or `None` if it cannot be told.
    pub port: Option<u16>,
    pub count: u64,
}

/// Follows the shims of interposed services, each by the directory its files are in.
#[derive(Default)]
pub struct Relay {
    followed: HashMap<String, Followed>,
}

impl Relay {
    /// The services to follow from now on, each by the port its clients use.
    pub fn follow<'a>(&mut self, targets: impl Iterator<Item = (u16, &'a Target)>) {
        let mut wanted: HashMap<String, (&Target, HashMap<u16, u16>)> = HashMap::new();
        for (port, target) in targets {
            let entry = wanted.entry(target.runner.directory());
            let (_, ports) = entry.or_insert_with(|| (target, HashMap::new()));
            ports.insert(target.port, port);
            if target.alone {
                ports.insert(0, port);
            }
        }
        self.followed
            .retain(|directory, _| wanted.contains_key(directory));
        for (directory, (target, ports)) in wanted {
            let followed = self.followed.entry(directory).or_insert_with(|| Followed {
                target: target.clone(),
                events: None,
                ports: HashMap::new(),
            });
            if followed.target != *target {
                *followed = Followed {
                    target: target.clone(),
                    events: None,
                    ports: HashMap::new(),
                };
            }
            followed.ports = ports;
        }
    }

    /// What the shims saw since the last call, and how many handshakes they could not tell of.
    pub fn read(&mut self) -> (Vec<Brokered>, Vec<Lost>) {
        let (mut brokered, mut lost) = (vec![], vec![]);
        for (directory, followed) in &mut self.followed {
            if followed.events.is_none() {
                let file = followed.target.runner.open("events", libc::O_RDONLY);
                followed.events = file.and_then(|file| Events::new(&file)).ok();
            }
            let Some(events) = &mut followed.events else {
                continue;
            };
            let (seen, missed) = events.read();
            if missed > 0 {
                // It takes more than 16000 handshakes a second on one service.
                warn!(
                    directory,
                    missed, "handshakes of an interposed service were lost"
                );
                lost.push(Lost {
                    port: followed.port(),
                    count: missed,
                });
            }
            brokered.extend(seen.into_iter().filter_map(|seen| followed.brokered(seen)));
        }
        (brokered, lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    /// Writes as the shim does, in one go.
    fn write(file: &File, number: u64, port: u16, group: u16, outcome: u8) {
        let mut slot = [0; SLOT];
        slot[..8].copy_from_slice(&(number + 1).to_ne_bytes());
        slot[8..12].copy_from_slice(&1500u32.to_ne_bytes());
        slot[12..14].copy_from_slice(&port.to_ne_bytes());
        slot[14..16].copy_from_slice(&group.to_ne_bytes());
        slot[16] = outcome;
        let offset = HEADER + (number % SLOTS) as usize * SLOT;
        file.write_all_at(&slot, offset as u64).unwrap();
        file.write_all_at(&(number + 1).to_ne_bytes(), 0).unwrap();
    }

    fn file() -> File {
        let file = tempfile::tempfile().unwrap();
        file.set_len(LEN as u64).unwrap();
        file
    }

    #[test]
    fn reads_what_is_written_after_it_started() {
        let file = file();
        write(&file, 0, 8443, 0x11ec, 1);
        let mut events = Events::new(&file).unwrap();
        assert_eq!(events.read(), (vec![], 0));

        write(&file, 1, 8443, 0x11ec, 1);
        write(&file, 2, 8443, 0, 2);
        write(&file, 3, 0, 0, 3);
        let (seen, lost) = events.read();
        assert_eq!(lost, 0);
        let seen: Vec<_> = seen.iter().map(|s| (s.port, s.group, s.outcome)).collect();
        assert_eq!(
            seen,
            [
                (8443, Some(NamedGroup::X25519MLKEM768), Outcome::Succeeded),
                (8443, None, Outcome::Refused),
                (0, None, Outcome::Failed),
            ]
        );
        assert_eq!(events.read(), (vec![], 0));
    }

    #[test]
    fn waits_for_a_slot_being_written_then_gives_up_on_it() {
        let file = file();
        let mut events = Events::new(&file).unwrap();
        // Counted, but the slot not written yet.
        file.write_all_at(&1u64.to_ne_bytes(), 0).unwrap();
        for _ in 0..PATIENCE {
            assert_eq!(events.read(), (vec![], 0));
        }
        assert_eq!(events.read(), (vec![], 1));
        write(&file, 1, 8443, 0x1d, 1);
        assert_eq!(events.read().0.len(), 1);
    }

    #[test]
    fn counts_what_was_overwritten_before_it_was_read() {
        let file = file();
        let mut events = Events::new(&file).unwrap();
        for number in 0..SLOTS + 10 {
            write(&file, number, 8443, 0x1d, 1);
        }
        let (seen, lost) = events.read();
        assert_eq!((seen.len() as u64, lost), (SLOTS, 10));
    }

    #[test]
    fn a_slot_taken_by_a_later_handshake_is_lost() {
        let file = file();
        let mut events = Events::new(&file).unwrap();
        file.write_all_at(&1u64.to_ne_bytes(), 0).unwrap();
        // The writer of 0 stalled, and the one of SLOTS took its slot.
        write(&file, SLOTS, 8443, 0x1d, 1);
        file.write_all_at(&1u64.to_ne_bytes(), 0).unwrap();
        assert_eq!(events.read(), (vec![], 1));
    }

    #[test]
    fn only_ports_with_a_migration_are_passed_on() {
        let followed = Followed {
            target: Target {
                runner: super::super::Runner::Systemd("web.service".into()),
                port: 8443,
                alone: true,
            },
            events: None,
            ports: [(8443, 443), (0, 443)].into(),
        };
        let seen = |port, outcome| Seen {
            port,
            group: None,
            outcome,
            latency: Duration::from_millis(2),
        };
        let ports = [8443, 0, 9443].map(|port| followed.brokered(seen(port, Outcome::Failed)));
        let ports = ports.map(|b| b.map(|b| (b.port, b.failure)));
        let client = Some(HandshakeFailure::Client);
        assert_eq!(ports, [Some((443, client)), Some((443, client)), None]);
        let refused = followed.brokered(seen(8443, Outcome::Refused)).unwrap();
        assert_eq!(refused.failure, Some(HandshakeFailure::Refused));
    }

    #[test]
    fn a_loss_is_put_on_a_service_only_when_there_is_one() {
        let followed = |ports: &[(u16, u16)]| Followed {
            target: Target {
                runner: super::super::Runner::Systemd("web.service".into()),
                port: 8443,
                alone: false,
            },
            events: None,
            ports: ports.iter().copied().collect(),
        };
        assert_eq!(followed(&[(8443, 443), (0, 443)]).port(), Some(443));
        // A lost slot does not say which of two services it was.
        assert_eq!(followed(&[(8443, 443), (9443, 943)]).port(), None);
        assert_eq!(followed(&[]).port(), None);
    }
}
