//! Open connections and listening ports, from the tables that Windows keeps. Needs no special rights.

use crate::util::CollectError;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use winsentinel_core::clock::filetime_to_ms;
use winsentinel_core::net::{Endpoint, Proto, State, canonical};

const MAX_BYTES: u32 = 64 << 20;

/// Calls `read(buffer, size)` until the buffer is large enough. The table can grow in between.
fn table(mut read: impl FnMut(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> Result<Vec<u64>, CollectError> {
    let mut size = 64 * 1024;
    for _ in 0..8 {
        // u64 elements give the alignment that the rows need.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut len = (buf.len() * 8) as u32;
        match read(Some(buf.as_mut_ptr().cast()), &mut len) {
            0 => return Ok(buf),
            e if e == ERROR_INSUFFICIENT_BUFFER.0 && len < MAX_BYTES => size = len.saturating_add(16 * 1024),
            e => return Err(CollectError::Code(e)),
        }
    }
    Err(CollectError::Code(ERROR_INSUFFICIENT_BUFFER.0))
}

/// Copies the rows of a table: a 32-bit count, padding, then the rows.
///
/// # Safety
/// `T` must be a plain C structure of integers, valid for every bit pattern.
unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
    let base = buf.as_ptr().cast::<u8>();
    let bytes = buf.len() * 8;
    if bytes < 4 {
        return Vec::new();
    }
    // SAFETY: at least 4 bytes were just checked, and the buffer is aligned.
    let count = unsafe { base.cast::<u32>().read() } as usize;
    let first = align_of::<T>().max(4);
    let fits = bytes.saturating_sub(first) / size_of::<T>();
    (0..count.min(fits))
        // SAFETY: `fits` keeps every row inside the buffer; the caller vouches for `T`.
        .map(|i| unsafe { base.add(first + i * size_of::<T>()).cast::<T>().read_unaligned() })
        .collect()
}

/// Ports are in network byte order in the lower half.
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn v6(raw: [u8; 16]) -> IpAddr {
    canonical(IpAddr::V6(Ipv6Addr::from(raw)))
}

fn tcp(state: u32, local: SocketAddr, remote: SocketAddr, pid: u32, created: i64) -> Option<Endpoint> {
    let listening = state == MIB_TCP_STATE_LISTEN.0 as u32;
    // 1 is closed and 12 is being deleted.
    (listening || (3..=11).contains(&state)).then_some(Endpoint {
        proto: Proto::Tcp,
        state: if listening { State::Listening } else { State::Connected },
        local,
        remote: (!listening).then_some(remote),
        pid,
        created: if created > 0 { filetime_to_ms(created) } else { 0 },
    })
}

pub fn endpoints() -> Result<Vec<Endpoint>, CollectError> {
    let mut out = Vec::new();
    let (four, six) = (u32::from(AF_INET.0), u32::from(AF_INET6.0));
    // SAFETY: `table` passes a writable buffer and its size in bytes.
    let t4 = table(|b, n| unsafe { GetExtendedTcpTable(b, n, false, four, TCP_TABLE_OWNER_MODULE_ALL, 0) })?;
    // SAFETY: `table` passes a writable buffer and its size in bytes.
    let t6 = table(|b, n| unsafe { GetExtendedTcpTable(b, n, false, six, TCP_TABLE_OWNER_MODULE_ALL, 0) })?;
    // SAFETY: `table` passes a writable buffer and its size in bytes.
    let u4 = table(|b, n| unsafe { GetExtendedUdpTable(b, n, false, four, UDP_TABLE_OWNER_PID, 0) })?;
    // SAFETY: `table` passes a writable buffer and its size in bytes.
    let u6 = table(|b, n| unsafe { GetExtendedUdpTable(b, n, false, six, UDP_TABLE_OWNER_PID, 0) })?;
    // SAFETY: a C structure of integers that matches the table class above. The same holds below.
    for r in unsafe { rows::<MIB_TCPROW_OWNER_MODULE>(&t4) } {
        let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
        let remote = SocketAddr::new(v4(r.dwRemoteAddr), port(r.dwRemotePort));
        out.extend(tcp(r.dwState, local, remote, r.dwOwningPid, r.liCreateTimestamp));
    }
    // SAFETY: as above.
    for r in unsafe { rows::<MIB_TCP6ROW_OWNER_MODULE>(&t6) } {
        let local = SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort));
        let remote = SocketAddr::new(v6(r.ucRemoteAddr), port(r.dwRemotePort));
        out.extend(tcp(r.dwState, local, remote, r.dwOwningPid, r.liCreateTimestamp));
    }
    let udp = |ip: IpAddr, raw: u32, pid: u32| Endpoint {
        proto: Proto::Udp,
        state: State::Listening,
        local: SocketAddr::new(ip, port(raw)),
        remote: None,
        pid,
        created: 0,
    };
    // SAFETY: as above.
    out.extend(
        unsafe { rows::<MIB_UDPROW_OWNER_PID>(&u4) }
            .iter()
            .map(|r| udp(v4(r.dwLocalAddr), r.dwLocalPort, r.dwOwningPid)),
    );
    // SAFETY: as above.
    out.extend(
        unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&u6) }
            .iter()
            .map(|r| udp(v6(r.ucLocalAddr), r.dwLocalPort, r.dwOwningPid)),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sees_own_sockets() {
        let me = std::process::id();
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(ip).unwrap();
            let at = server.local_addr().unwrap();
            let client = TcpStream::connect(at).unwrap();
            let udp = UdpSocket::bind(ip).unwrap();
            let list = endpoints().unwrap();
            let mine: Vec<&Endpoint> = list.iter().filter(|e| e.pid == me).collect();
            assert!(mine.iter().any(|e| e.state == State::Listening && e.local == at && e.proto == Proto::Tcp));
            assert!(mine.iter().any(|e| e.proto == Proto::Udp && e.local == udp.local_addr().unwrap()));
            let c = mine.iter().find(|e| e.remote == Some(at) && e.local == client.local_addr().unwrap()).unwrap();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
            assert!((now - c.created).abs() < 10_000, "created {} now {now}", c.created);
        }
    }
}
