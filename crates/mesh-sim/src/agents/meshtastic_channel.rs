//! Host-side legacy Meshtastic PSK channel service. CTR does not authenticate.
use aes::{Aes128, Aes256};
use ctr::cipher::{KeyIvInit, StreamCipher};
use meshtastic_forwarding::ack::ChannelSealer;

#[derive(Clone)]
pub enum Psk {
    Aes128([u8; 16]),
    Aes256([u8; 32]),
}

#[derive(Clone)]
pub struct Channel {
    hash: u8,
    key: Psk,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongChannel,
    BufferTooSmall,
}

impl Channel {
    /// `name` is the effective channel name and `key` is the expanded PSK.
    pub fn new(name: &[u8], key: Psk) -> Self {
        let key_bytes: &[u8] = match &key {
            Psk::Aes128(bytes) => bytes,
            Psk::Aes256(bytes) => bytes,
        };
        let hash = name.iter().chain(key_bytes).fold(0, |acc, byte| acc ^ byte);
        Self { hash, key }
    }

    pub const fn hash(&self) -> u8 {
        self.hash
    }

    /// Encrypt or decrypt bytes in place. The caller must avoid nonce reuse.
    pub fn apply(&self, sender: u32, packet_id: u32, bytes: &mut [u8]) {
        let mut nonce = [0u8; 16];
        nonce[..4].copy_from_slice(&packet_id.to_le_bytes());
        nonce[8..12].copy_from_slice(&sender.to_le_bytes());
        match &self.key {
            Psk::Aes128(key) => {
                ctr::Ctr32BE::<Aes128>::new(key.into(), (&nonce).into()).apply_keystream(bytes);
            }
            Psk::Aes256(key) => {
                ctr::Ctr32BE::<Aes256>::new(key.into(), (&nonce).into()).apply_keystream(bytes);
            }
        }
    }
}

impl ChannelSealer for Channel {
    type Error = Error;

    fn seal(
        &mut self,
        sender: u32,
        packet_id: u32,
        channel_hash: u8,
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<u32, Error> {
        if channel_hash != self.hash {
            return Err(Error::WrongChannel);
        }
        let dst = output
            .get_mut(..plaintext.len())
            .ok_or(Error::BufferTooSmall)?;
        dst.copy_from_slice(plaintext);
        self.apply(sender, packet_id, dst);
        Ok(plaintext.len() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_ctr_matches_openssl_vectors_across_blocks() {
        // OpenSSL enc -aes-{128,256}-ctr, IV 7856341200000000efcdab8900000000.
        let vectors: [(Psk, [u8; 32]); 2] = [
            (
                Psk::Aes128(core::array::from_fn(|i| i as u8)),
                [
                    0xd0, 0xa2, 0xca, 0xbb, 0x4c, 0x7b, 0xc5, 0x2c, 0xd2, 0xa4, 0x0c, 0x6d, 0xad,
                    0xd7, 0xa6, 0x70, 0x22, 0x5d, 0xd3, 0x3c, 0x90, 0x39, 0xcb, 0x1e, 0x2d, 0x51,
                    0x91, 0x4d, 0x8f, 0x5d, 0x01, 0xaa,
                ],
            ),
            (
                Psk::Aes256(core::array::from_fn(|i| i as u8)),
                [
                    0xdd, 0x39, 0x82, 0x48, 0xe0, 0xde, 0x10, 0xdd, 0x00, 0xa6, 0x94, 0xca, 0x8f,
                    0x90, 0x8a, 0xc9, 0xca, 0x5b, 0xda, 0xe6, 0x17, 0xd0, 0xb2, 0xf8, 0xb9, 0xad,
                    0xa5, 0xbf, 0x81, 0xa6, 0xc8, 0xe4,
                ],
            ),
        ];
        for (key, expected) in vectors {
            let channel = Channel::new(b"test", key);
            let mut payload = *b"Meshtastic channel known vector!";
            channel.apply(0x89ab_cdef, 0x1234_5678, &mut payload);
            assert_eq!(payload, expected);
            channel.apply(0x89ab_cdef, 0x1234_5678, &mut payload);
            assert_eq!(&payload, b"Meshtastic channel known vector!");
        }
    }

    #[test]
    fn channel_hash_uses_effective_name_and_expanded_psk() {
        let channel = Channel::new(b"abc", Psk::Aes128([1; 16]));
        assert_eq!(channel.hash(), b'a' ^ b'b' ^ b'c');
    }
}
