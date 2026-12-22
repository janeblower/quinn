//! How a client lays out its first flight: packet numbers, packets per datagram, CRYPTO data.

use std::ops::Not;

use super::*;
use crate::{
    FixedLengthConnectionIdParser,
    crypto::ServerConfig as _,
    frame::{self, Frame},
    packet::{Header, PartialDecode, SpaceId},
};

/// A packet a client sent; the frames of Initial packets, which anyone can decrypt.
#[derive(Debug)]
struct Sent {
    space: SpaceId,
    number: Option<u64>,
    number_len: usize,
    frames: Vec<Frame>,
    /// The length of the packet and of the datagram it came in
    len: usize,
    datagram: usize,
}

/// Connects with `transport` on the client and returns the client's datagrams up to the end of
/// the handshake, each as its packets.
fn handshake(transport: TransportConfig) -> Vec<Vec<Sent>> {
    handshake_offering(transport, vec![b"h3".to_vec()])
}

/// [`handshake`], the client offering `alpn`, which the server takes.
fn handshake_offering(transport: TransportConfig, alpn: Vec<Vec<u8>>) -> Vec<Vec<Sent>> {
    exchange(transport, None, alpn).0
}

/// Connects with `transport` on the client, and on the server too if `server`, and returns the
/// datagrams each side sent up to the end of the handshake, each as its packets.
fn exchange(
    transport: TransportConfig,
    server: Option<TransportConfig>,
    alpn: Vec<Vec<u8>>,
) -> (Vec<Vec<Sent>>, Vec<Vec<Sent>>) {
    let _guard = subscribe();
    let mut server_config =
        ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn.clone())));
    if let Some(server) = server {
        server_config.transport_config(Arc::new(server));
    }
    let mut pair = Pair::new(Default::default(), server_config);
    let mut config = ClientConfig::new(Arc::new(client_crypto_with_alpn(alpn)));
    config.transport_config(Arc::new(transport));
    let client_ch = pair.begin_connect(config);
    let (mut client, mut server) = (Vec::new(), Vec::new());
    for _ in 0..100 {
        pair.client.drive(pair.time, pair.server.addr);
        client.extend(
            pair.client
                .outbound
                .iter()
                .map(|(_, contents)| contents.clone()),
        );
        pair.drive_client();
        pair.server.drive(pair.time, pair.client.addr);
        server.extend(
            pair.server
                .outbound
                .iter()
                .map(|(_, contents)| contents.clone()),
        );
        pair.drive_server();
        let wakeup = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup());
        match wakeup {
            _ if pair.client.inbound.is_empty().not() => {}
            Some(time) => pair.time = pair.time.max(time),
            None => break,
        }
        if pair.client_conn_mut(client_ch).is_handshaking().not() && server.len() > 2 {
            break;
        }
    }
    assert!(
        !pair.client_conn_mut(client_ch).is_handshaking(),
        "handshake did not complete"
    );
    let original_dst_cid = *PartialDecode::new(
        BytesMut::from(&client[0][..]),
        &FixedLengthConnectionIdParser::new(0),
        &[1],
        false,
    )
    .unwrap()
    .0
    .dst_cid();
    let keys = server_crypto().initial_keys(1, &original_dst_cid).unwrap();
    (
        decode(client, &*keys.header.remote, &*keys.packet.remote),
        decode(server, &*keys.header.local, &*keys.packet.local),
    )
}

fn decode(
    datagrams: Vec<Bytes>,
    header_key: &dyn crate::crypto::HeaderKey,
    packet_key: &dyn crate::crypto::PacketKey,
) -> Vec<Vec<Sent>> {
    datagrams
        .into_iter()
        .map(|datagram| {
            let mut packets = Vec::new();
            let mut rest = Some(BytesMut::from(&datagram[..]));
            while let Some(bytes) = rest.take() {
                let len = bytes.len();
                let (partial, next) =
                    PartialDecode::new(bytes, &FixedLengthConnectionIdParser::new(8), &[1], true)
                        .unwrap();
                rest = next;
                let len = len - rest.as_ref().map_or(0, |rest| rest.len());
                let Some(space) = partial.space() else {
                    continue;
                };
                if space != SpaceId::Initial {
                    packets.push(Sent {
                        space,
                        number: None,
                        number_len: 0,
                        frames: Vec::new(),
                        len,
                        datagram: datagram.len(),
                    });
                    continue;
                }
                let mut packet = partial.finish(Some(header_key)).unwrap();
                let Header::Initial(header) = &packet.header else {
                    unreachable!()
                };
                let number = header.number.expand(0);
                packet_key
                    .decrypt(number, &packet.header_data, &mut packet.payload)
                    .unwrap();
                let frames = frame::Iter::new(packet.payload.freeze())
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                packets.push(Sent {
                    space,
                    number: Some(number),
                    number_len: header.number.len(),
                    frames,
                    len,
                    datagram: datagram.len(),
                });
            }
            packets
        })
        .collect()
}

#[test]
fn initial_packet_number_is_configurable() {
    let mut transport = TransportConfig::default();
    transport.initial_packet_number(1);
    let datagrams = handshake(transport);
    let numbers: Vec<u64> = datagrams
        .iter()
        .flatten()
        .filter(|sent| sent.space == SpaceId::Initial)
        .filter_map(|sent| sent.number)
        .collect();
    assert_eq!(numbers[0], 1);
    assert!(
        numbers.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "{numbers:?}"
    );

    let datagrams = handshake(TransportConfig::default());
    assert_eq!(datagrams[0][0].number, Some(0));
}

#[test]
fn packets_can_keep_a_datagram_each() {
    let datagrams = handshake(TransportConfig::default());
    assert!(
        datagrams.iter().any(|packets| packets.len() > 1),
        "quinn coalesces by default"
    );

    let mut transport = TransportConfig::default();
    transport.coalesce_packets(false);
    let datagrams = handshake(transport);
    for packets in &datagrams {
        assert_eq!(packets.len(), 1, "{datagrams:?}");
    }
    assert!(
        datagrams
            .iter()
            .any(|packets| packets[0].space == SpaceId::Handshake)
    );
}

#[test]
fn handshake_acks_can_go_alone() {
    let mut transport = TransportConfig::default();
    transport.coalesce_packets(false);
    let together = handshake(transport)
        .iter()
        .filter(|packets| packets[0].space == SpaceId::Handshake)
        .count();

    let mut transport = TransportConfig::default();
    transport.coalesce_packets(false);
    transport.handshake_acks_alone(true);
    let alone = handshake(transport)
        .iter()
        .filter(|packets| packets[0].space == SpaceId::Handshake)
        .count();
    assert_eq!(alone, together + 1);
}

/// The CRYPTO frames of a client's Initial packet, the PING frames and the runs of PADDING.
fn layout(sent: &Sent) -> (Vec<(u64, usize)>, usize, usize) {
    let mut crypto = Vec::new();
    let (mut pings, mut runs, mut padding) = (0, 0, false);
    for frame in &sent.frames {
        match frame {
            Frame::Crypto(frame) => crypto.push((frame.offset, frame.data.len())),
            Frame::Ping => pings += 1,
            Frame::Padding if !padding => runs += 1,
            _ => {}
        }
        padding = matches!(frame, Frame::Padding);
    }
    (crypto, pings, runs)
}

/// The CRYPTO data of the client's first Initial packets, as ranges sorted by offset, which must
/// leave no gap.
fn covered(datagrams: &[Vec<Sent>]) -> u64 {
    let mut ranges: Vec<(u64, usize)> = datagrams
        .iter()
        .flatten()
        .filter(|sent| sent.space == SpaceId::Initial)
        .take(2)
        .flat_map(|sent| layout(sent).0)
        .collect();
    ranges.sort();
    ranges.iter().fold(0, |end, &(offset, len)| {
        assert!(offset <= end, "gap before {offset}: {ranges:?}");
        end.max(offset + len as u64)
    })
}

#[test]
fn chaos_protection_scrambles_the_client_hello() {
    let plain = handshake(TransportConfig::default());
    let (crypto, pings, runs) = layout(&plain[0][0]);
    assert_eq!((crypto.len(), pings, runs), (1, 0, 1));

    let mut transport = TransportConfig::default();
    transport.chaos_protection(true);
    let scrambled = handshake(transport);
    let (crypto, pings, runs) = layout(&scrambled[0][0]);
    assert!(crypto.len() >= 3, "{crypto:?}");
    assert!(pings >= 2);
    assert!(runs >= 2);
    assert!(covered(&scrambled) > 200);
}

#[test]
fn chaos_protection_sends_the_ends_of_a_long_client_hello_first() {
    // Protocols enough to take the hello over one packet.
    let alpn: Vec<Vec<u8>> = (0..8u8).map(|i| vec![b'a' + i; 200]).collect();
    let mut transport = TransportConfig::default();
    transport.chaos_protection(true);
    transport.coalesce_packets(false);
    let datagrams = handshake_offering(transport, alpn);
    let total = covered(&datagrams);
    assert!(total > 1500, "{total}");
    let (first, ..) = layout(&datagrams[0][0]);
    assert!(first.iter().any(|&(offset, _)| offset == 0));
    assert!(
        first
            .iter()
            .any(|&(offset, len)| offset + len as u64 == total),
        "the tail first: {first:?}"
    );
    let head = first
        .iter()
        .filter(|&&(offset, _)| offset < 100)
        .map(|&(offset, len)| offset + len as u64)
        .max()
        .unwrap();
    assert!((55..87).contains(&head), "{first:?}");
    let (second, ..) = layout(&datagrams[1][0]);
    assert!(
        second.iter().any(|&(offset, _)| offset == head),
        "the middle next: {second:?}"
    );
}

#[test]
fn long_header_packet_numbers_can_be_sized_by_a_window() {
    let alpn: Vec<Vec<u8>> = (0..8u8).map(|i| vec![b'a' + i; 200]).collect();
    let mut transport = TransportConfig::default();
    transport.initial_packet_number(1);
    transport.chaos_protection(true);
    transport.coalesce_packets(false);
    transport.packet_number_window(Some(40_000));
    let datagrams = handshake_offering(transport, alpn.clone());
    let lengths: Vec<(u64, usize)> = datagrams
        .iter()
        .flatten()
        .filter(|sent| sent.space == SpaceId::Initial)
        .map(|sent| (sent.number.unwrap(), sent.number_len))
        .collect();
    // The second packet follows the padding of the first, the third new keys.
    assert_eq!(lengths[..3], [(1, 1), (2, 2), (3, 1)], "{lengths:?}");

    let datagrams = handshake_offering(TransportConfig::default(), alpn);
    assert!(
        datagrams
            .iter()
            .flatten()
            .all(|sent| sent.space != SpaceId::Initial || sent.number_len == 1)
    );
}

#[test]
fn a_small_first_datagram_ends_the_batch() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport.coalesce_packets(false);
    transport.handshake_acks_alone(true);
    let transport = Arc::new(transport);
    let mut server = server_config();
    server.transport_config(transport.clone());
    let mut config = ClientConfig::new(Arc::new(client_crypto()));
    config.transport_config(transport);
    let mut pair = Pair::new(Default::default(), server);
    let client_ch = pair.begin_connect(config);
    pair.drive_client();
    pair.drive_server();
    // The server's flight arriving a datagram at a time has the client's last Handshake ACK,
    // sent alone and unpadded, open a batch that its Finished must not join.
    let flight = mem::take(&mut pair.client.inbound);
    assert!(flight.len() > 1, "{} datagrams", flight.len());
    for datagram in flight {
        pair.client.inbound.push_back(datagram);
        pair.drive_client();
    }
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_handshaking());
}

fn quic_go() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.quic_go(true);
    transport.initial_mtu(1280);
    transport.min_mtu(1280);
    transport
}

#[test]
fn quic_go_lays_out_a_client_s_initial_packets() {
    let datagrams = handshake(quic_go());
    let first = &datagrams[0][0];
    assert_eq!(
        (first.space, first.number, first.number_len),
        (SpaceId::Initial, Some(0), 2)
    );
    assert_eq!(first.datagram, 1280);
    assert!(
        matches!(first.frames[0], Frame::Padding),
        "{:?}",
        first.frames
    );
    // The hello of `localhost`, its second half after the rest.
    let mut crypto = layout(first).0;
    crypto.sort();
    assert!((2..=3).contains(&crypto.len()), "{crypto:?}");
    assert_eq!(crypto[0].0, 0);
    assert_eq!(crypto[1].1, 5, "{crypto:?}");
    assert!(covered(&datagrams) > 200);

    // Initial ACK, Handshake and 1-RTT in one datagram, the padding in the Initial packet.
    let coalesced = datagrams
        .iter()
        .find(|packets| packets.len() > 1 && packets[0].space == SpaceId::Initial)
        .expect("an Initial packet in front of others");
    let initial = &coalesced[0];
    assert_eq!(initial.datagram, 1280);
    assert!(
        matches!(initial.frames[..], [Frame::Ack(_), Frame::Padding]),
        "{:?}",
        initial.frames
    );
    assert!(coalesced[1..].iter().map(|sent| sent.len).sum::<usize>() < 200);

    let plain = handshake(TransportConfig::default());
    assert!(plain.iter().flatten().all(|sent| sent.number_len != 2));
}

#[test]
fn quic_go_pads_a_server_s_initial_packet() {
    let alpn = vec![b"h3".to_vec()];
    let (_, server) = exchange(quic_go(), Some(quic_go()), alpn);
    let initial = &server[0][0];
    assert_eq!(
        (initial.number, initial.number_len),
        (Some(0), 2),
        "{server:?}"
    );
    assert_eq!(initial.datagram, 1280);
    assert!(
        matches!(
            initial.frames[..],
            [Frame::Ack(_), Frame::Padding, Frame::Crypto(_)]
        ),
        "{:?}",
        initial.frames
    );
}

/// Connects with quic-go's profile on both ends, losing the datagrams `lost` picks by the side that
/// sent them (`true` for the server) and their index on it, and returns whether both ends finished
/// the handshake.
fn quic_go_handshake_losing(lost: impl Fn(bool, usize) -> bool) -> bool {
    let _guard = subscribe();
    let alpn = vec![b"h3".to_vec()];
    let mut server_config =
        ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(alpn.clone())));
    server_config.transport_config(Arc::new(quic_go()));
    let mut pair = Pair::new(Default::default(), server_config);
    let mut config = ClientConfig::new(Arc::new(client_crypto_with_alpn(alpn)));
    config.transport_config(Arc::new(quic_go()));
    let client_ch = pair.begin_connect(config);
    let mut sent = [0, 0];
    for _ in 0..200 {
        pair.client.drive(pair.time, pair.server.addr);
        for (_, buffer) in pair.client.outbound.drain(..).collect::<Vec<_>>() {
            sent[0] += 1;
            if !lost(false, sent[0] - 1) {
                let at = pair.time + pair.latency;
                pair.server
                    .inbound
                    .push_back((at, None, buffer.as_ref().into()));
            }
        }
        pair.server.drive(pair.time, pair.client.addr);
        for (_, buffer) in pair.server.outbound.drain(..).collect::<Vec<_>>() {
            sent[1] += 1;
            if !lost(true, sent[1] - 1) {
                let at = pair.time + pair.latency;
                pair.client
                    .inbound
                    .push_back((at, None, buffer.as_ref().into()));
            }
        }
        let server_done = pair
            .server
            .connections
            .values()
            .any(|conn| !conn.is_handshaking());
        if server_done && !pair.client_conn_mut(client_ch).is_handshaking() {
            return true;
        }
        if pair.client_conn_mut(client_ch).is_closed() {
            return false;
        }
        match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
            Some(time) => pair.time = pair.time.max(time),
            None => return false,
        }
    }
    false
}

#[test]
fn quic_go_survives_a_lost_server_first_flight() {
    assert!(quic_go_handshake_losing(|server, i| server && i == 0));
    assert!(quic_go_handshake_losing(|server, i| server && i < 3));
}

#[test]
fn quic_go_survives_a_lost_client_first_flight() {
    assert!(quic_go_handshake_losing(|server, i| !server && i == 0));
    assert!(quic_go_handshake_losing(|server, i| !server && i < 2));
}

#[test]
fn quic_go_survives_lost_handshake_packets() {
    assert!(quic_go_handshake_losing(|server, i| server && i == 1));
    assert!(quic_go_handshake_losing(|server, i| !server && i == 1));
    assert!(quic_go_handshake_losing(|_, i| i % 3 == 1));
}
