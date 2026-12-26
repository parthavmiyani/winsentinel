//! Tests for `net`: joining connections with programs, and finding steady rhythms.

use super::*;

const NOW: i64 = 1_800_000_000_000;

fn ticks(ms: i64) -> i64 {
    (ms + 11_644_473_600_000) * 10_000
}

fn process(pid: u32, name: &str, started_ms: i64) -> RawProcess {
    RawProcess {
        pid,
        name: name.into(),
        path: Some(format!(r"C:\Apps\{name}")),
        created: ticks(started_ms),
        ..Default::default()
    }
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn contact(time: i64, pid: u32, port: u16, remote: &str) -> Contact {
    Contact { time, pid, proto: Proto::Tcp, local_port: port, remote: addr(remote) }
}

fn endpoint(state: State, local: &str, remote: Option<&str>, created: i64) -> Endpoint {
    Endpoint { proto: Proto::Tcp, state, local: addr(local), remote: remote.map(addr), pid: 5, created }
}

/// Repeatable pseudo-random numbers in 0..1.
struct Noise(u64);
impl Noise {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as f64 / (1u64 << 31) as f64
    }
}

#[test]
fn finds_beacons_with_and_without_jitter() {
    let steady: Vec<i64> = (0..20).map(|i| NOW + i * 60_000).collect();
    let b = beacon(&steady).unwrap();
    assert_eq!((b.interval_secs, b.jitter_percent, b.contacts), (60.0, 0.0, 20));

    // A pause that varies by up to half, as attack tools offer.
    for seed in 0..50 {
        let mut n = Noise(seed);
        let mut t = NOW;
        let times: Vec<i64> = (0..60)
            .map(|_| {
                t += (60_000.0 * (0.5 + 0.5 * n.next())) as i64;
                t
            })
            .collect();
        assert!(beacon(&times).is_some(), "seed {seed}");
    }
}

#[test]
fn irregular_contacts_are_no_beacon() {
    // Visits by a person: random, independent times.
    for (visits, allowed) in [(12, 8), (25, 2), (60, 0)] {
        let hits = random_visits(1000, visits);
        assert!(hits <= allowed, "{hits} of 1000 series with {visits} visits");
    }
}

/// How many of `series` look like a beacon, though every pause is random.
fn random_visits(series: u64, visits: usize) -> usize {
    (0..series)
        .filter(|&seed| {
            let mut n = Noise(seed + 1000);
            let mut t = NOW;
            let times: Vec<i64> = (0..visits)
                .map(|_| {
                    t += (-n.next().max(1e-9).ln() * 90_000.0) as i64;
                    t
                })
                .collect();
            beacon(&times).is_some()
        })
        .count()
}

#[test]
fn beacon_limits() {
    let every = |n: i64, ms: i64| (0..n).map(|i| NOW + i * ms).collect::<Vec<_>>();
    assert!(beacon(&[]).is_none());
    assert!(beacon(&every(9, 120_000)).is_none(), "too few");
    assert!(beacon(&every(60, 6_000)).is_none(), "too fast: a busy program, not a beacon");
    assert!(beacon(&every(10, 60_000)).is_none(), "too short a time");
    // Bursts of three connections, and every fifth contact missed.
    let bursts: Vec<i64> =
        (0..30).filter(|i| i % 5 != 3).flat_map(|i| [0, 900, 1800].map(|d| NOW + i * 60_000 + d)).collect();
    let b = beacon(&bursts).unwrap();
    assert!((59.0..=61.0).contains(&b.interval_secs), "{b:?}");
}

#[test]
fn scopes() {
    for (ip, s) in [
        ("127.0.0.1", Scope::Loopback),
        ("::1", Scope::Loopback),
        ("::ffff:127.0.0.1", Scope::Loopback),
        ("0.0.0.0", Scope::Unspecified),
        ("192.168.1.9", Scope::Local),
        ("172.20.0.1", Scope::Local),
        ("100.96.0.1", Scope::Local),
        ("239.255.255.250", Scope::Local),
        ("fe80::1", Scope::Local),
        ("fd00::1", Scope::Local),
        ("ff02::fb", Scope::Local),
        ("::ffff:10.0.0.1", Scope::Local),
        ("8.8.8.8", Scope::Internet),
        ("172.32.0.1", Scope::Internet),
        ("100.128.0.1", Scope::Internet),
        ("2606:4700::1111", Scope::Internet),
    ] {
        assert_eq!(Scope::of(ip.parse().unwrap()), s, "{ip}");
    }
}

#[test]
fn base_domains() {
    for (name, base) in [
        ("a.b.example.com", "example.com"),
        ("example.com", "example.com"),
        ("x.example.co.uk", "example.co.uk"),
        ("co.uk", "co.uk"),
        ("t.me", "t.me"),
        ("web.telegram.org", "telegram.org"),
        ("localhost", "localhost"),
        ("", ""),
    ] {
        assert_eq!(base_domain(name), base, "{name}");
    }
}

#[test]
fn joins_program_name_and_address() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    let seen = Seen {
        lookups: vec![Lookup::new(NOW, 5, "Api.Example.com.", "::ffff:1.2.3.4;").unwrap()],
        contacts: vec![contact(NOW, 5, 5000, "1.2.3.4:443"), contact(NOW, 5, 5001, "9.9.9.9:443")],
        sent: Some(vec![(5, Proto::Tcp, addr("1.2.3.4:443"), 700)]),
        dns_since: Some(NOW - 5000),
        ..Default::default()
    };
    t.observe(NOW, p.iter(), seen);
    let f = t.flows();
    assert_eq!(f.len(), 2);
    let named = f.iter().find(|f| f.key.dest == Dest::Name("api.example.com".into())).unwrap();
    assert_eq!((named.contacts, named.sent, named.no_lookup), (1, Some(700), false));
    assert!(f.iter().any(|f| f.key.dest == Dest::Ip("9.9.9.9".parse().unwrap()) && f.no_lookup));
}

#[test]
fn a_missing_lookup_is_only_claimed_when_it_would_have_been_seen() {
    for (started, since) in [(NOW - 9000, Some(NOW - 5000)), (NOW - 1000, None)] {
        let mut t = Tracker::default();
        let p = [process(5, "a.exe", started)];
        let contacts = vec![contact(NOW, 5, 5000, "9.9.9.9:443")];
        t.observe(NOW, p.iter(), Seen { contacts, dns_since: since, ..Default::default() });
        assert!(!t.flows()[0].no_lookup);
    }
}

#[test]
fn the_same_connection_counts_once() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    for i in 0..5 {
        let now = NOW + i * 30_000;
        let seen = Seen {
            endpoints: Some(vec![endpoint(State::Connected, "10.0.0.2:5000", Some("1.2.3.4:443"), NOW)]),
            contacts: if i == 0 { vec![contact(NOW + 20, 5, 5000, "1.2.3.4:443")] } else { vec![] },
            ..Default::default()
        };
        t.observe(now, p.iter(), seen);
    }
    assert_eq!((t.flows()[0].contacts, t.flows()[0].open), (1, 1));
    // The same local port, used again for a new connection.
    let again = endpoint(State::Connected, "10.0.0.2:5000", Some("1.2.3.4:443"), NOW + 200_000);
    t.observe(NOW + 200_000, p.iter(), Seen { endpoints: Some(vec![again]), ..Default::default() });
    assert_eq!(t.flows()[0].contacts, 2);
}

#[test]
fn incoming_connections_are_not_contacts() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    let list = vec![
        endpoint(State::Listening, "0.0.0.0:8080", None, 0),
        endpoint(State::Connected, "10.0.0.2:8080", Some("1.2.3.4:50000"), NOW),
    ];
    t.observe(NOW, p.iter(), Seen { endpoints: Some(list), ..Default::default() });
    assert!(t.flows().is_empty());
    let l: Vec<_> = t.listeners().collect();
    assert_eq!((l.len(), l[0].port, l[0].scope), (1, 8080, Scope::Unspecified));
}

#[test]
fn a_reused_pid_is_not_confused() {
    let mut t = Tracker::default();
    let old = [process(5, "old.exe", NOW - 100_000)];
    t.observe(NOW - 50_000, old.iter(), Seen::default());
    let new = [process(5, "new.exe", NOW - 10_000)];
    let contacts = vec![contact(NOW - 60_000, 5, 1, "1.1.1.1:1"), contact(NOW, 5, 2, "2.2.2.2:2")];
    t.observe(NOW, new.iter(), Seen { contacts, ..Default::default() });
    let by = |ip: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        t.flows().iter().find(|f| f.ip == ip).map(|f| f.program.name.clone())
    };
    assert_eq!(by("1.1.1.1").as_deref(), Some("old.exe"));
    assert_eq!(by("2.2.2.2").as_deref(), Some("new.exe"));
}

#[test]
fn a_new_hour_keeps_the_rhythm() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    for i in 0..12 {
        let now = NOW + i * 600_000;
        let contacts = vec![contact(now, 5, 1000 + i as u16, "1.2.3.4:443")];
        t.observe(now, p.iter(), Seen { contacts, ..Default::default() });
        if i % 6 == 5 {
            t.next_hour(now);
        }
    }
    let f = t.flows();
    assert!(!f[0].active() && f[0].beacon().is_some_and(|b| b.interval_secs == 600.0));
}

#[test]
fn unknown_programs_are_counted_not_guessed() {
    let mut t = Tracker::default();
    let contacts = vec![contact(NOW, 99, 1, "1.2.3.4:443")];
    t.observe(NOW, [].iter(), Seen { contacts, ..Default::default() });
    assert_eq!((t.flows().len(), t.unknown), (0, 1));
}

#[test]
fn a_flood_of_destinations_is_limited() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    let contacts = (0..6000u32)
        .map(|i| Contact {
            remote: SocketAddr::new(IpAddr::V4((0x0B00_0000 + i).into()), 80),
            ..contact(NOW, 5, 1, "1.1.1.1:1")
        })
        .collect();
    t.observe(NOW, p.iter(), Seen { contacts, ..Default::default() });
    assert_eq!((t.flows().len(), t.skipped), (MAX_FLOWS, 1000));
}

#[test]
fn rows_hide_what_they_should() {
    let mut t = Tracker::default();
    let p = [process(5, "a.exe", NOW - 1000)];
    let seen = Seen {
        lookups: vec![
            Lookup::new(NOW, 5, "secret-project.example.com", "1.1.1.1").unwrap(),
            Lookup::new(NOW, 5, "other.example.com", "2.2.2.2").unwrap(),
        ],
        contacts: vec![contact(NOW, 5, 1, "1.1.1.1:443"), contact(NOW, 5, 2, "2.2.2.2:443")],
        ..Default::default()
    };
    t.observe(NOW, p.iter(), seen);
    let rows = |d: Detail| {
        net_rows(&t.flows(), |_| d).iter().map(|r| (r.destination.as_str().to_owned(), r.contacts)).collect::<Vec<_>>()
    };
    assert_eq!(rows(Detail::Domain), [("example.com".to_owned(), 2)]);
    assert_eq!(rows(Detail::Count), [(HIDDEN.to_owned(), 2)]);
    assert_eq!(rows(Detail::Full).len(), 2);
}

#[test]
fn addresses_survive_redaction() {
    for ip in ["1.2.3.4", "2606:4700:4700::1111", "2a00:1450:4001:82f::200e"] {
        assert_eq!(shown_destination(&Dest::Ip(ip.parse().unwrap()), Detail::Full).as_str(), ip);
    }
}
