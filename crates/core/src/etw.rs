//! Decodes Windows trace events from plain bytes and holds them until the next tick.
//!
//! The payload is untrusted: a program can send forged DNS events about itself, and paths, command
//! lines and names are chosen by whoever starts the program. So every read is checked, every list
//! has a limit, and nothing here can panic.

use crate::clock;
use crate::net::{Contact, Lookup, Proto, Scope, canonical};
use crate::raw::Integrity;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAX_STARTS: usize = 5_000;
const MAX_LOOKUPS: usize = 20_000;
const MAX_CONTACTS: usize = 20_000;
const MAX_REMOTES: usize = 20_000;
/// A command line can have 32,767 characters.
const MAX_WIDE: usize = 33_000;
/// UDP has no connections. A pause of this length starts a new contact.
const UDP_PAUSE_MS: i64 = 5_000;
const UDP_FORGET_MS: i64 = 300_000;
/// Creation times of the same process from two sources differ by less than this (FILETIME ticks).
const SAME_START: i64 = 20_000_000;

/// Where an event comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Dns,
    Process,
    Network,
    /// The older kernel events. Only these carry the original command line.
    SystemProcess,
}

/// The part of an event that is not payload.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub provider: Provider,
    pub id: u16,
    pub opcode: u8,
    pub version: u8,
    /// The process that was running when the event was written. The kernel sets it.
    pub pid: u32,
    /// FILETIME.
    pub time: i64,
}

/// Event IDs of `Microsoft-Windows-Kernel-Network` that are used: sent, connected, accepted.
pub const NETWORK_IDS: &[u16] = &[10, 12, 15, 26, 28, 31, 42, 58];
/// Event ID of `Microsoft-Windows-Kernel-Process` that is used: a process started.
pub const PROCESS_IDS: &[u16] = &[1];
/// Event ID of `Microsoft-Windows-DNS-Client` that is used: a question was answered.
pub const DNS_IDS: &[u16] = &[3008];

/// A process start as the kernel saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub pid: u32,
    /// The parent that the process claims. Its creator can choose this freely.
    pub ppid: u32,
    /// The process that really started it.
    pub creator: u32,
    /// FILETIME.
    pub created: i64,
    /// Kernel path, such as `\Device\HarddiskVolume3\...`.
    pub image: String,
    pub integrity: Option<Integrity>,
    /// As given at the start. A process can rewrite its own copy later, but not this one.
    pub cmdline: Option<String>,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_le_bytes)
    }
    /// Ports are stored in network byte order.
    fn port(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    /// UTF-16 text up to its NUL.
    fn wide(&mut self) -> Option<String> {
        let mut units = Vec::new();
        loop {
            match self.u16()? {
                0 => return Some(String::from_utf16_lossy(&units)),
                u if units.len() < MAX_WIDE => units.push(u),
                _ => {}
            }
        }
    }
    fn skip_ansi(&mut self) -> Option<()> {
        let end = self.0.iter().position(|&b| b == 0)?;
        self.take(end + 1).map(drop)
    }
    /// Skips a security ID and returns its last part.
    fn sid(&mut self) -> Option<Option<u32>> {
        let [_revision, count] = self.array::<2>()?;
        self.take(6)?;
        let mut last = None;
        for _ in 0..count {
            last = Some(self.u32()?);
        }
        Some(last)
    }
}

/// `ProcessStart` of `Microsoft-Windows-Kernel-Process`.
fn process_start(h: &Header, data: &[u8]) -> Option<Start> {
    let mut b = Bytes(data);
    let pid = b.u32()?;
    let numbered = h.version >= 3;
    if numbered {
        b.take(8)?; // Sequence number.
    }
    let created = b.i64()?;
    let ppid = b.u32()?;
    if numbered {
        b.take(8)?;
    }
    b.u32()?; // Session.
    if h.version >= 1 {
        b.u32()?; // Flags.
    }
    let mut integrity = None;
    if numbered {
        b.take(8)?; // Elevation type and state.
        integrity = b.sid()?.map(Integrity::from_rid);
    }
    Some(Start { pid, ppid, creator: h.pid, created, image: b.wide()?, integrity, cmdline: None })
}

/// `Process` of the system logger, on x64. Returns the PID and the command line.
fn command_line(h: &Header, data: &[u8]) -> Option<(u32, String)> {
    let mut b = Bytes(data);
    b.take(8)?; // Unique key.
    let pid = b.u32()?;
    b.take(12)?; // Parent, session, exit status.
    b.take(8)?; // Page directory.
    if h.version >= 4 {
        b.u32()?; // Flags.
    }
    // A user is written as a TOKEN_USER (16 bytes) and the SID. Without one there are 4 zero bytes.
    if b.0.get(..4)? == [0; 4] {
        b.take(4)?;
    } else {
        b.take(16)?;
        b.sid()?;
    }
    b.skip_ansi()?;
    Some((pid, b.wide()?))
}

struct Traffic {
    pid: u32,
    size: u32,
    remote: SocketAddr,
    local_port: u16,
}

fn traffic(data: &[u8], v6: bool) -> Option<Traffic> {
    let mut b = Bytes(data);
    let (pid, size) = (b.u32()?, b.u32()?);
    let ip = if v6 {
        let ip = IpAddr::V6(Ipv6Addr::from(b.array::<16>()?));
        b.take(16)?;
        ip
    } else {
        let ip = IpAddr::V4(Ipv4Addr::from(b.array::<4>()?));
        b.take(4)?;
        ip
    };
    let (port, local_port) = (b.port()?, b.port()?);
    Some(Traffic { pid, size, remote: SocketAddr::new(canonical(ip), port), local_port })
}

fn lookup(h: &Header, data: &[u8]) -> Option<Lookup> {
    let mut b = Bytes(data);
    let name = b.wide()?;
    b.take(12)?; // Type and options.
    b.u32()?; // Status.
    let results = b.wide().unwrap_or_default();
    Lookup::new(clock::filetime_to_ms(h.time), h.pid, &name, &results)
}

/// Everything since the last call of `take`.
#[derive(Debug, Default)]
pub struct Batch {
    pub starts: Vec<Start>,
    pub lookups: Vec<Lookup>,
    pub contacts: Vec<Contact>,
    /// Bytes sent, by process and remote address.
    pub sent: Vec<(u32, Proto, SocketAddr, u64)>,
    /// Events that did not fit or could not be read.
    pub dropped: u64,
    pub received: u64,
}

/// Holds decoded events until the sampler collects them. Every list has a limit.
#[derive(Default)]
pub struct Buffer {
    starts: Vec<Start>,
    commands: Vec<(u32, i64, String)>,
    lookups: Vec<Lookup>,
    contacts: Vec<Contact>,
    sent: HashMap<(u32, Proto, SocketAddr), u64>,
    udp: HashMap<(u32, SocketAddr), i64>,
    dropped: u64,
    received: u64,
}

/// Adds an item, or counts it as dropped if it is unreadable or the list is full.
fn push<T>(list: &mut Vec<T>, max: usize, item: Option<T>, dropped: &mut u64) {
    match item {
        Some(i) if list.len() < max => list.push(i),
        _ => *dropped += 1,
    }
}

impl Buffer {
    /// Decodes one event and keeps what it says.
    pub fn push(&mut self, h: &Header, data: &[u8]) {
        match h.provider {
            Provider::Dns if DNS_IDS.contains(&h.id) => {
                push(&mut self.lookups, MAX_LOOKUPS, lookup(h, data), &mut self.dropped);
            }
            Provider::Process if PROCESS_IDS.contains(&h.id) => {
                push(&mut self.starts, MAX_STARTS, process_start(h, data), &mut self.dropped);
            }
            // Others are ends, and a list of all processes when the session starts.
            Provider::SystemProcess if h.opcode == 1 => {
                let c = command_line(h, data).map(|(pid, c)| (pid, h.time, c));
                push(&mut self.commands, MAX_STARTS, c, &mut self.dropped);
            }
            Provider::Network if NETWORK_IDS.contains(&h.id) => self.network(h, data),
            _ => return,
        }
        self.received += 1;
    }

    fn network(&mut self, h: &Header, data: &[u8]) {
        let v6 = matches!(h.id, 26 | 28 | 31 | 58);
        let Some(t) = traffic(data, v6) else {
            self.dropped += 1;
            return;
        };
        if matches!(Scope::of(t.remote.ip()), Scope::Loopback | Scope::Unspecified) {
            return;
        }
        let time = clock::filetime_to_ms(h.time);
        let proto = if matches!(h.id, 42 | 58) { Proto::Udp } else { Proto::Tcp };
        let connected = match h.id {
            12 | 28 => true,
            42 | 58 => {
                let key = (t.pid, t.remote);
                let room = self.udp.len() < MAX_REMOTES || self.udp.contains_key(&key);
                let last = if room { self.udp.insert(key, time) } else { None };
                room && last.is_none_or(|l| time - l > UDP_PAUSE_MS)
            }
            15 | 31 => return, // Someone connected to this PC. Listening ports show who may.
            _ => false,
        };
        if connected {
            let c = Contact { time, pid: t.pid, proto, local_port: t.local_port, remote: t.remote };
            push(&mut self.contacts, MAX_CONTACTS, Some(c), &mut self.dropped);
        }
        if matches!(h.id, 10 | 26 | 42 | 58) {
            let key = (t.pid, proto, t.remote);
            if self.sent.len() < MAX_REMOTES || self.sent.contains_key(&key) {
                let s = self.sent.entry(key).or_default();
                *s = s.saturating_add(u64::from(t.size));
            } else {
                self.dropped += 1;
            }
        }
    }

    /// Hands over what was collected. Process starts after `before` (FILETIME) stay for the next
    /// call, because their two halves arrive through different sessions. What those processes did
    /// stays too: without the start, nobody could tell whose it was if they have ended by now.
    pub fn take(&mut self, before: i64) -> Batch {
        let (mut starts, later): (Vec<Start>, Vec<Start>) =
            std::mem::take(&mut self.starts).into_iter().partition(|s| s.created < before);
        self.starts = later;
        for s in &mut starts {
            let found = self
                .commands
                .iter()
                .enumerate()
                .filter(|(_, c)| c.0 == s.pid)
                .map(|(i, c)| ((c.1 - s.created).abs(), i))
                .min()
                .filter(|(d, _)| *d < SAME_START);
            if let Some((_, i)) = found {
                s.cmdline = Some(self.commands.swap_remove(i).2);
            }
        }
        self.commands.retain(|c| c.1 >= before - SAME_START);
        let newest = clock::filetime_to_ms(before);
        self.udp.retain(|_, t| *t > newest - UDP_FORGET_MS);

        let waits: HashSet<u32> = self.starts.iter().map(|s| s.pid).collect();
        let (later, lookups) = std::mem::take(&mut self.lookups).into_iter().partition(|l| waits.contains(&l.pid));
        self.lookups = later;
        let (later, contacts) = std::mem::take(&mut self.contacts).into_iter().partition(|c| waits.contains(&c.pid));
        self.contacts = later;
        let (later, sent): (HashMap<_, _>, HashMap<_, _>) =
            std::mem::take(&mut self.sent).into_iter().partition(|((pid, _, _), _)| waits.contains(pid));
        self.sent = later;
        Batch {
            starts,
            lookups,
            contacts,
            sent: sent.into_iter().map(|((p, q, r), n)| (p, q, r, n)).collect(),
            dropped: std::mem::take(&mut self.dropped),
            received: std::mem::take(&mut self.received),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 134_000_000_000_000_000;

    fn header(provider: Provider, id: u16, version: u8) -> Header {
        Header { provider, id, opcode: 1, version, pid: 77, time: T }
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    fn sid(rid: u32) -> Vec<u8> {
        let mut v = vec![1, 1, 0, 0, 0, 0, 0, 16];
        v.extend(rid.to_le_bytes());
        v
    }

    fn start(version: u8, pid: u32, image: &str) -> Vec<u8> {
        let mut v = pid.to_le_bytes().to_vec();
        if version >= 3 {
            v.extend(9u64.to_le_bytes());
        }
        v.extend(T.to_le_bytes());
        v.extend(50u32.to_le_bytes());
        if version >= 3 {
            v.extend(8u64.to_le_bytes());
        }
        v.extend(1u32.to_le_bytes());
        if version >= 1 {
            v.extend(0u32.to_le_bytes());
        }
        if version >= 3 {
            v.extend([1, 0, 0, 0, 0, 0, 0, 0]);
            v.extend(sid(0x3000));
        }
        v.extend(wide(image));
        v
    }

    fn command(pid: u32, user: bool, cmd: &str) -> Vec<u8> {
        let mut v = vec![1; 8];
        v.extend(pid.to_le_bytes());
        v.extend([0; 12]);
        v.extend([2; 8]);
        v.extend([0; 4]);
        if user {
            v.extend([3; 16]);
            v.extend(sid(1001));
        } else {
            v.extend([0; 4]);
        }
        v.extend(b"powershell.exe\0");
        v.extend(wide(cmd));
        v.extend(wide(""));
        v
    }

    fn packet(pid: u32, size: u32, ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut v = pid.to_le_bytes().to_vec();
        v.extend(size.to_le_bytes());
        v.extend(ip);
        v.extend([192, 168, 1, 2]);
        v.extend(port.to_be_bytes());
        v.extend(50_000u16.to_be_bytes());
        v.extend([0; 16]);
        v
    }

    #[test]
    fn reads_every_version_of_a_process_start() {
        for version in 0..=5 {
            let mut b = Buffer::default();
            b.push(&header(Provider::Process, 1, version), &start(version, 5, r"\Device\X\a.exe"));
            let s = b.take(T + 1).starts;
            assert_eq!(s.len(), 1, "version {version}");
            assert_eq!((s[0].pid, s[0].ppid, s[0].creator, s[0].created), (5, 50, 77, T));
            assert_eq!(s[0].image, r"\Device\X\a.exe");
            assert_eq!(s[0].integrity, (version >= 3).then_some(Integrity::High));
        }
    }

    #[test]
    fn joins_the_command_line_and_waits_for_late_halves() {
        for user in [true, false] {
            let mut b = Buffer::default();
            b.push(&header(Provider::Process, 1, 3), &start(3, 5, "a"));
            assert!(b.take(T).starts.is_empty(), "too fresh");
            b.push(&header(Provider::SystemProcess, 0, 4), &command(6, user, "other"));
            b.push(&header(Provider::SystemProcess, 0, 4), &command(5, user, "powershell -enc AAAA"));
            assert_eq!(b.take(T + 1).starts[0].cmdline.as_deref(), Some("powershell -enc AAAA"));
        }
    }

    /// A program that starts, connects and ends within seconds must keep its connections.
    #[test]
    fn activity_waits_for_the_start_of_its_process() {
        let mut b = Buffer::default();
        b.push(&header(Provider::Process, 1, 3), &start(3, 5, "a"));
        for pid in [5, 6] {
            b.push(&header(Provider::Network, 12, 0), &packet(pid, 0, [1, 2, 3, 4], 443));
            b.push(&header(Provider::Network, 10, 0), &packet(pid, 100, [1, 2, 3, 4], 443));
        }
        let mut dns = wide("example.com");
        dns.extend([0; 16]);
        dns.extend(wide("1.2.3.4;"));
        b.push(&Header { pid: 5, ..header(Provider::Dns, 3008, 0) }, &dns);

        let first = b.take(T);
        assert!(first.starts.is_empty() && first.lookups.is_empty());
        assert_eq!((first.contacts.len(), first.contacts[0].pid), (1, 6), "others don't wait");
        assert_eq!((first.sent.len(), first.sent[0].0), (1, 6));

        let second = b.take(T + 1);
        assert_eq!((second.starts[0].pid, second.contacts[0].pid, second.lookups[0].pid), (5, 5, 5));
        assert_eq!((second.sent[0].0, second.sent[0].3), (5, 100));
    }

    #[test]
    fn counts_traffic_and_contacts() {
        let mut b = Buffer::default();
        b.push(&header(Provider::Network, 12, 0), &packet(5, 0, [1, 2, 3, 4], 443));
        b.push(&header(Provider::Network, 10, 0), &packet(5, 100, [1, 2, 3, 4], 443));
        b.push(&header(Provider::Network, 10, 0), &packet(5, 50, [1, 2, 3, 4], 443));
        b.push(&header(Provider::Network, 10, 0), &packet(5, 50, [127, 0, 0, 1], 443));
        b.push(&header(Provider::Network, 11, 0), &packet(5, 9999, [1, 2, 3, 4], 443));
        let t = b.take(T + 1);
        let remote: SocketAddr = "1.2.3.4:443".parse().unwrap();
        assert_eq!(t.sent, [(5, Proto::Tcp, remote, 150)]);
        assert_eq!(t.contacts.len(), 1);
        assert_eq!((t.contacts[0].remote, t.contacts[0].local_port), (remote, 50_000));
    }

    #[test]
    fn a_steady_udp_stream_is_one_contact() {
        let mut b = Buffer::default();
        let mut send = |secs: i64| {
            let h = Header { time: T + secs * 10_000_000, ..header(Provider::Network, 42, 0) };
            b.push(&h, &packet(5, 10, [1, 2, 3, 4], 443));
        };
        (0..60).for_each(&mut send);
        send(90);
        let t = b.take(T + 1);
        assert_eq!(t.contacts.len(), 2);
        assert_eq!(t.sent[0].3, 610);
    }

    #[test]
    fn reads_dns_answers() {
        let mut v = wide("Example.COM");
        v.extend(1u32.to_le_bytes());
        v.extend(0u64.to_le_bytes());
        v.extend(0u32.to_le_bytes());
        v.extend(wide("type:  5 cdn.example.net;::ffff:1.2.3.4;2606:4700::1;"));
        let mut b = Buffer::default();
        b.push(&header(Provider::Dns, 3008, 0), &v);
        let l = b.take(T).lookups;
        assert_eq!((l[0].name.as_str(), l[0].pid), ("example.com", 77));
        assert_eq!(l[0].addresses, ["1.2.3.4".parse::<IpAddr>().unwrap(), "2606:4700::1".parse().unwrap()]);
    }

    /// Every shortened or damaged payload must be counted, not crash or invent facts.
    #[test]
    fn survives_damaged_events() {
        let whole = [
            (Provider::Process, 1, start(3, 5, "abc")),
            (Provider::SystemProcess, 0, command(5, true, "abc")),
            (Provider::Network, 12, packet(5, 1, [1, 2, 3, 4], 80)),
            (Provider::Network, 58, packet(5, 1, [1, 2, 3, 4], 80)),
            (Provider::Dns, 3008, wide("a")),
        ];
        for (provider, id, data) in whole {
            for len in 0..data.len() {
                let mut b = Buffer::default();
                b.push(&header(provider, id, 4), &data[..len]);
                b.push(&header(provider, id, 4), &vec![0xFF; len]);
                assert!(b.take(T + 1).starts.is_empty() || provider != Provider::Process);
            }
        }
    }

    #[test]
    fn a_flood_is_limited_and_counted() {
        let mut b = Buffer::default();
        for i in 0..(MAX_REMOTES as u32 + 10) {
            let [_, x, y, z] = i.to_be_bytes();
            b.push(&header(Provider::Network, 42, 0), &packet(5, 1, [11, x, y, z], 53));
        }
        let t = b.take(T + 1);
        assert_eq!((t.sent.len(), t.contacts.len(), t.dropped), (MAX_REMOTES, MAX_CONTACTS, 10));
    }
}
