//! Bounds-checked TLV cursors and CRC-16/CCITT-FALSE shared by `config` and `storage`.

/// Errors produced by [`TlvReader`] and [`TlvWriter`] without mutating cursors or buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlvError {
    Truncated,
    InvalidTagLen,
    BufferTooSmall,
}

/// Computes CRC-16/CCITT-FALSE (`poly = 0x1021`, `init = 0xFFFF`, `xorout = 0x0000`)
/// using the branchless byte-step update.
pub const fn crc16_ccitt_false(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut x = ((crc >> 8) as u8) ^ bytes[i];
        x ^= x >> 4;
        let x16 = x as u16;
        crc = (crc << 8) ^ (x16 << 12) ^ (x16 << 5) ^ x16;
        i += 1;
    }
    crc
}

/// Bounds-checked TLV reader over a framed payload slice.
///
/// Preflights both header and value length before advancing its cursor so failed reads
/// leave the reader position unchanged.
pub struct TlvReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TlvReader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub fn next_tlv(&mut self) -> Result<Option<(u8, &'a [u8])>, TlvError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let Some(val_start) = self.pos.checked_add(2) else {
            return Err(TlvError::Truncated);
        };
        if val_start > self.buf.len() {
            return Err(TlvError::Truncated);
        }
        let tag = self.buf[self.pos];
        let len = self.buf[self.pos + 1] as usize;
        let Some(val_end) = val_start.checked_add(len) else {
            return Err(TlvError::Truncated);
        };
        if val_end > self.buf.len() {
            return Err(TlvError::Truncated);
        }
        let val = &self.buf[val_start..val_end];
        self.pos = val_end;
        Ok(Some((tag, val)))
    }
}

/// Bounds-checked TLV writer with atomic preflight capacity checks.
///
/// Failed writes leave both the output buffer and write cursor completely untouched.
pub struct TlvWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TlvWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn len(&self) -> usize {
        self.pos
    }

    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    pub fn write_tlv(&mut self, tag: u8, value: &[u8]) -> Result<(), TlvError> {
        if value.len() > u8::MAX as usize {
            return Err(TlvError::InvalidTagLen);
        }
        let need = 2 + value.len();
        let Some(end) = self.pos.checked_add(need) else {
            return Err(TlvError::BufferTooSmall);
        };
        if end > self.buf.len() {
            return Err(TlvError::BufferTooSmall);
        }
        self.buf[self.pos] = tag;
        self.buf[self.pos + 1] = value.len() as u8;
        let start = self.pos + 2;
        let mut i = 0usize;
        while i < value.len() {
            self.buf[start + i] = value[i];
            i += 1;
        }
        self.pos = end;
        Ok(())
    }
}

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

            // Remaining capacity is 1 byte; writing a 0-byte TLV needs 2 bytes and must not touch buf/pos.
            assert_eq!(writer.write_tlv(0x20, &[]), Err(TlvError::BufferTooSmall));
            assert_eq!(writer.len(), 4);
        }
        assert_eq!(buf, [0x10, 2, 1, 2, 0xAA]);

        // Value exceeding u8::MAX fails before touching buf/pos.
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

        // Truncated reader payload leaves cursor untouched.
        let truncated = [0x10, 4, 1, 2];
        let mut reader = TlvReader::new(&truncated);
        assert_eq!(reader.next_tlv(), Err(TlvError::Truncated));
        assert_eq!(reader.position(), 0);
    }
}
