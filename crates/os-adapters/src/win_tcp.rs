//! Native Win32 TCP listener enumeration (Spec 04 §2.2).
//!
//! Uses `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_LISTENER` so no
//! `netstat` process is spawned. The pure parsers in `windows.rs` remain the
//! tested fallback.

#![cfg(windows)]

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::host::ListeningPort;

/// Enumerate TCP listeners through `iphlpapi!GetExtendedTcpTable`.
pub fn native_tcp_listeners() -> Vec<ListeningPort> {
    let mut listeners = ipv4_listeners();
    listeners.extend(ipv6_listeners());
    listeners
}

#[cfg(windows)]
fn ipv4_listeners() -> Vec<ListeningPort> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    // First call sizes the buffer.
    // SAFETY: passing a null table pointer with a valid size out-pointer is the
    // documented sizing probe; the call only writes `size`.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` is sized from the probe above and `size` is its length in
    // bytes, so the API writes at most `size` bytes.
    let status = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if status != 0 {
        return Vec::new();
    }

    let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    let header = std::mem::size_of::<u32>();
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();

    let mut listeners = Vec::with_capacity(count);
    for index in 0..count {
        let offset = header + index * row_size;
        if offset + row_size > buffer.len() {
            break;
        }
        // SAFETY: bounds checked above; the row is valid for `row_size` bytes and
        // `MIB_TCPROW_OWNER_PID` is `#[repr(C)]` so the cast is layout-correct.
        let row: MIB_TCPROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast()) };
        // `dwLocalAddr` is in network byte order.
        let address = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        listeners.push(ListeningPort {
            address: address.to_string(),
            port: network_port(row.dwLocalPort),
            process: row.dwOwningPid.to_string(),
        });
    }
    listeners
}

#[cfg(windows)]
fn ipv6_listeners() -> Vec<ListeningPort> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let mut size: u32 = 0;
    // SAFETY: sizing probe as above, with the IPv6 address family.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer length matches the size returned by the probe.
    let status = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if status != 0 {
        return Vec::new();
    }

    let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    let header = std::mem::size_of::<u32>();
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();

    let mut listeners = Vec::with_capacity(count);
    for index in 0..count {
        let offset = header + index * row_size;
        if offset + row_size > buffer.len() {
            break;
        }
        // SAFETY: bounds checked above; layout matches `MIB_TCP6ROW_OWNER_PID`.
        let row: MIB_TCP6ROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast()) };
        let address = Ipv6Addr::from(row.ucLocalAddr);
        listeners.push(ListeningPort {
            address: address.to_string(),
            port: network_port(row.dwLocalPort),
            process: row.dwOwningPid.to_string(),
        });
    }
    listeners
}

/// TCP ports are stored in network byte order in the low 16 bits.
#[cfg(windows)]
fn network_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_decoding_is_network_order() {
        // Port 443 stored big-endian in the low half: 0x0000BB01.
        assert_eq!(network_port(0x0000_BB01), 443);
        // Port 11434 (0x2CAA) stored big-endian: 0x0000AA2C.
        assert_eq!(network_port(0x0000_AA2C), 11434);
    }
}
