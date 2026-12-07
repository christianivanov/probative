//! Reads the kernel's socket tables of a network namespace, as a readiness
//! probe prints them: each of `/proc/net/tcp`, `tcp6`, `udp` and `udp6` after
//! a line `== <path>`. The tables are written by the kernel, not by the PoC.

/// Whether the tables show a TCP socket listening on `port` or a UDP socket
/// bound to it and not connected: a server that is ready for the target.
///
/// Anything that is not a well-formed table row is ignored, so a truncated
/// or unexpected output can only make the answer `false`.
pub(crate) fn ready_on(tables: &[u8], port: u16) -> bool {
    let text = String::from_utf8_lossy(tables);
    let mut protocol = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("== ") {
            protocol = match path.trim() {
                "/proc/net/tcp" | "/proc/net/tcp6" => Some(Protocol::Tcp),
                "/proc/net/udp" | "/proc/net/udp6" => Some(Protocol::Udp),
                _ => None,
            };
            continue;
        }
        let Some(protocol) = protocol else { continue };
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl, local_address, rem_address, st, ...
        let [slot, local, _remote, state, ..] = fields.as_slice() else {
            continue;
        };
        if !slot.ends_with(':') || slot.len() < 2 {
            continue;
        }
        let Some(local_port) = local
            .rsplit_once(':')
            .and_then(|(_, hex)| u16::from_str_radix(hex, 16).ok())
        else {
            continue;
        };
        let ready_state = match protocol {
            Protocol::Tcp => "0A",
            Protocol::Udp => "07",
        };
        if local_port == port && *state == ready_state {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
enum Protocol {
    Tcp,
    Udp,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    fn tables(sections: &[(&str, &[&str])]) -> Vec<u8> {
        let mut out = String::new();
        for (path, rows) in sections {
            out.push_str(&format!("== {path}\n{TCP_HEADER}\n"));
            for row in *rows {
                out.push_str(row);
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    // Port 8000 is 1F40.
    const LISTEN_8000: &str = "   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 1234 1 0000000000000000 100 0 0 10 0";
    const ESTABLISHED_8000: &str = "   1: 0100007F:1F40 0100007F:9C40 01 00000000:00000000 00:00000000 00000000 65534        0 1235 1 0000000000000000 20 4 30 10 -1";
    const UDP_BOUND_69: &str = "  12: 00000000:0045 00000000:0000 07 00000000:00000000 00:00000000 00000000 65534        0 1236 2 0000000000000000 0";
    const TCP6_LISTEN_8000: &str = "   0: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 1237 1 0000000000000000 100 0 0 10 0";

    #[test]
    fn a_listening_tcp_socket_on_the_port_is_ready() {
        assert!(ready_on(
            &tables(&[("/proc/net/tcp", &[LISTEN_8000])]),
            8000
        ));
        assert!(ready_on(
            &tables(&[("/proc/net/tcp6", &[TCP6_LISTEN_8000])]),
            8000
        ));
        assert!(!ready_on(
            &tables(&[("/proc/net/tcp", &[LISTEN_8000])]),
            8001
        ));
    }

    #[test]
    fn a_connected_tcp_socket_is_not_a_listener() {
        assert!(!ready_on(
            &tables(&[("/proc/net/tcp", &[ESTABLISHED_8000])]),
            8000
        ));
    }

    #[test]
    fn a_bound_udp_socket_on_the_port_is_ready() {
        let udp = tables(&[("/proc/net/tcp", &[]), ("/proc/net/udp", &[UDP_BOUND_69])]);
        assert!(ready_on(&udp, 69));
        // The same row read as TCP is not a listener: the state differs.
        assert!(!ready_on(
            &tables(&[("/proc/net/tcp", &[UDP_BOUND_69])]),
            69
        ));
    }

    #[test]
    fn rows_outside_a_known_table_and_malformed_rows_are_ignored() {
        let mut text = format!("{LISTEN_8000}\n").into_bytes();
        text.extend(tables(&[("/proc/net/raw", &[LISTEN_8000])]));
        text.extend(b"== /proc/net/tcp\n   0: 0100007F:XYZW 00000000:0000 0A\n   0: 0100007F\n");
        text.extend(b"   x 0100007F:1F40 00000000:0000 0A\n");
        assert!(!ready_on(&text, 8000));
        assert!(!ready_on(b"", 8000));
        assert!(!ready_on(&[0xff, 0xfe, b'\n'], 8000));
    }
}
