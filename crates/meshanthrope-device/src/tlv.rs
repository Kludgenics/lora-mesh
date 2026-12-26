//! Streaming CRC-16/CCITT-FALSE and checked TLV cursors re-exported from [`miser::tlv`].

pub use miser::tlv::{crc16_ccitt_false, crc16_ccitt_false_update, TlvError, TlvReader, TlvWriter};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_ccitt_false_kat() {
        assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);
    }

    #[test]
    fn tlv_writer_preflight_leaves_buf_and_pos_unchanged_on_error() {
        let mut buf = [0xAAu8; 5];
        {
            let mut writer = TlvWriter::new(&mut buf);
            assert_eq!(writer.write_tlv(0x10, &[1, 2]), Ok(()));
            assert_eq!(writer.len(), 4);

            assert_eq!(writer.write_tlv(0x20, &[]), Err(TlvError::BufferTooSmall));
            assert_eq!(writer.len(), 4);
        }
        assert_eq!(buf, [0x10, 2, 1, 2, 0xAA]);

        let mut buf2 = [0xBBu8; 4];
        {
            let mut writer = TlvWriter::new(&mut buf2);
            let oversized = [0u8; 256];
            assert_eq!(
                writer.write_tlv(0x30, &oversized),
                Err(TlvError::InvalidTagLen)
            );
            assert_eq!(writer.len(), 0);
        }
        assert_eq!(buf2, [0xBB; 4]);

        let truncated = [0x10, 4, 1, 2];
        let mut reader = TlvReader::new(&truncated);
        assert_eq!(reader.next_tlv(), Err(TlvError::Truncated));
        assert_eq!(reader.position(), 0);
    }
}
