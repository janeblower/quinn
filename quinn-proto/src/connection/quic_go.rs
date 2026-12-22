//! quic-go's Initial packets: the payload as `appendPacketPayload` writes it, and the ClientHello
//! cut in the server name as `initialCryptoStream` cuts it.

use std::collections::VecDeque;

use bytes::BufMut;
use rand::{Rng, seq::SliceRandom};

use crate::{VarInt, frame};

/// Rewrites the payload of the packet ending at the end of `buffer`, whose last frames are
/// `crypto`: `padding` bytes of PADDING ahead of them, after the ACK, and the frames shuffled.
pub(super) fn lay_out(
    buffer: &mut Vec<u8>,
    crypto: Option<&VecDeque<frame::Crypto>>,
    padding: usize,
    rng: &mut impl Rng,
) {
    let mut frames: Vec<&frame::Crypto> = crypto.into_iter().flatten().collect();
    let encoded: usize = frames.iter().map(|frame| encoded_len(frame)).sum();
    let start = buffer.len() - encoded;
    debug_assert!(frames.iter().all(|frame| {
        let mut out = Vec::new();
        frame.encode(&mut out);
        buffer[start..]
            .windows(out.len())
            .any(|window| window == out)
    }));
    frames.shuffle(rng);
    let mut payload = Vec::with_capacity(encoded);
    frames.iter().for_each(|frame| frame.encode(&mut payload));
    buffer.truncate(start);
    buffer.put_bytes(0, padding);
    buffer.extend_from_slice(&payload);
}

fn encoded_len(frame: &frame::Crypto) -> usize {
    let size = |value: u64| VarInt::from_u64(value).map_or(8, |value| value.size());
    1 + size(frame.offset) + size(frame.data.len() as u64) + frame.data.len()
}

/// Where quic-go cuts a ClientHello: from the middle of the server name to its end, a part it
/// sends after all the rest (`findSNIAndECH`); `None` for a hello without a name.
pub(super) fn cut(hello: &[u8]) -> Option<(usize, usize)> {
    let mut reader = Reader(hello);
    let (kind, length) = (reader.u8()?, reader.u24()?);
    if kind != 1 || length != hello.len() - 4 {
        return None;
    }
    reader.skip(2 + 32)?;
    let session = reader.u8()?.into();
    reader.skip(session)?;
    let ciphers = reader.u16()?.into();
    reader.skip(ciphers)?;
    let compression = reader.u8()?.into();
    reader.skip(compression)?;
    let extensions = usize::from(reader.u16()?);
    let end = hello.len() - reader.0.len() + extensions;
    while hello.len() - reader.0.len() + 4 <= end {
        let (kind, length) = (reader.u16()?, usize::from(reader.u16()?));
        if kind != 0 {
            reader.skip(length)?;
            continue;
        }
        let mut names = Reader(reader.0.get(..length)?);
        names.u16()?;
        while let Some(kind) = names.u8() {
            let name = usize::from(names.u16()?);
            if kind == 0 {
                let at = hello.len() - reader.0.len() + length - names.0.len();
                names.0.get(..name)?;
                return Some((at + name / 2, at + name));
            }
            names.skip(name)?;
        }
        return None;
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn skip(&mut self, n: usize) -> Option<()> {
        self.0 = self.0.get(n..)?;
        Some(())
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let bytes = self.0.get(..N)?.try_into().ok()?;
        self.0 = &self.0[N..];
        Some(bytes)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[byte]| byte)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn u24(&mut self) -> Option<usize> {
        self.take::<3>()
            .map(|[a, b, c]| u32::from_be_bytes([0, a, b, c]) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn hello(name: &[u8]) -> Vec<u8> {
        let mut extensions = vec![0xff, 0x01, 0, 1, 0];
        let mut sni = vec![0, 0];
        sni.extend(((name.len() + 5) as u16).to_be_bytes());
        sni.extend(((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name);
        extensions.extend(sni);
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut out = vec![1, 0];
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn cuts_the_name_in_half() {
        let hello = hello(b"example.com");
        let (start, end) = cut(&hello).unwrap();
        let at = hello.windows(11).position(|w| w == b"example.com").unwrap();
        assert_eq!((start, end), (at + 5, at + 11));
        assert_eq!(cut(&hello[..hello.len() - 1]), None);
        let mut nameless = hello.clone();
        nameless[4 + 2 + 32 + 1 + 2 + 2 + 2 + 2 + 5] = 0xaa;
        assert_eq!(cut(&nameless), None);
    }

    #[test]
    fn padding_follows_the_ack() {
        let crypto: VecDeque<_> = [(0, &b"head"[..]), (9, b"tail")]
            .into_iter()
            .map(|(offset, data)| frame::Crypto {
                offset,
                data: Bytes::from_static(data),
            })
            .collect();
        let mut buffer = vec![0xaa, 0x02, 0x00];
        crypto.iter().for_each(|frame| frame.encode(&mut buffer));
        let unpadded = buffer.len();
        let mut orders = std::collections::HashSet::new();
        for _ in 0..32 {
            let mut laid = buffer.clone();
            lay_out(&mut laid, Some(&crypto), 5, &mut rand::rng());
            assert_eq!(laid.len(), unpadded + 5);
            assert_eq!(&laid[..8], &[0xaa, 0x02, 0x00, 0, 0, 0, 0, 0]);
            orders.insert(laid[8..].to_vec());
        }
        assert_eq!(orders.len(), 2, "the frames are shuffled");
    }
}
