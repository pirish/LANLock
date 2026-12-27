use zeroize::Zeroizing;

use crate::{
    crypto::{aead_open, aead_seal, make_aead_nonce, Secret32},
    error::ProtoError,
};

pub const FRAME_MAGIC: [u8; 2] = [0x4C, 0x4C]; // "LL"
pub const PROTOCOL_VERSION_MAJOR: u8 = 1;
pub const PROTOCOL_VERSION_MINOR: u8 = 0;
pub const HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD_LEN: usize = 16_384;
pub const FLAG_ENCRYPTED: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    ClientHello = 0x01,
    ServerChallenge = 0x02,
    AttestationSubmit = 0x03,
    UnlockDecision = 0x04,
    RelayRequest = 0x10,
    RelayResponse = 0x11,
    BeaconHello = 0x21,
    BeaconChallenge = 0x22,
    BeaconShareRequest = 0x23,
    BeaconShareResponse = 0x24,
    ProtocolError = 0x7F,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0x01 => Ok(Self::ClientHello),
            0x02 => Ok(Self::ServerChallenge),
            0x03 => Ok(Self::AttestationSubmit),
            0x04 => Ok(Self::UnlockDecision),
            0x10 => Ok(Self::RelayRequest),
            0x11 => Ok(Self::RelayResponse),
            0x21 => Ok(Self::BeaconHello),
            0x22 => Ok(Self::BeaconChallenge),
            0x23 => Ok(Self::BeaconShareRequest),
            0x24 => Ok(Self::BeaconShareResponse),
            0x7F => Ok(Self::ProtocolError),
            other => Err(ProtoError::UnknownMsgType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version_major: u8,
    pub version_minor: u8,
    pub msg_type: MsgType,
    pub flags: u8,
    pub payload_len: u16,
}

impl FrameHeader {
    pub fn new(msg_type: MsgType, encrypted: bool, payload_len: usize) -> Result<Self, ProtoError> {
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge(payload_len));
        }
        Ok(Self {
            version_major: PROTOCOL_VERSION_MAJOR,
            version_minor: PROTOCOL_VERSION_MINOR,
            msg_type,
            flags: if encrypted { FLAG_ENCRYPTED } else { 0 },
            payload_len: payload_len as u16,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        (self.flags & FLAG_ENCRYPTED) != 0
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let len_be = self.payload_len.to_be_bytes();
        [
            FRAME_MAGIC[0],
            FRAME_MAGIC[1],
            self.version_major,
            self.version_minor,
            self.msg_type as u8,
            self.flags,
            len_be[0],
            len_be[1],
        ]
    }

    pub fn from_bytes(buf: &[u8; HEADER_LEN]) -> Result<Self, ProtoError> {
        if buf[0] != FRAME_MAGIC[0] || buf[1] != FRAME_MAGIC[1] {
            return Err(ProtoError::InvalidMagic);
        }
        let version_major = buf[2];
        let version_minor = buf[3];
        if version_major != PROTOCOL_VERSION_MAJOR {
            return Err(ProtoError::UnsupportedVersion(version_major));
        }
        let msg_type = MsgType::from_u8(buf[4])?;
        let flags = buf[5];
        let payload_len = u16::from_be_bytes([buf[6], buf[7]]);
        if (payload_len as usize) > MAX_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge(payload_len as usize));
        }
        Ok(Self {
            version_major,
            version_minor,
            msg_type,
            flags,
            payload_len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn encode_plain(msg_type: MsgType, cbor_payload: Vec<u8>) -> Result<Vec<u8>, ProtoError> {
        let header = FrameHeader::new(msg_type, false, cbor_payload.len())?;
        let mut raw = Vec::with_capacity(HEADER_LEN + cbor_payload.len());
        raw.extend_from_slice(&header.to_bytes());
        raw.extend_from_slice(&cbor_payload);
        Ok(raw)
    }

    pub fn encode_encrypted(
        msg_type: MsgType,
        key: &Secret32,
        seq: u64,
        plaintext_cbor: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let ct_len = plaintext_cbor.len() + 16; // Poly1305 tag
        let header = FrameHeader::new(msg_type, true, ct_len)?;
        let header_bytes = header.to_bytes();
        let nonce = make_aead_nonce(seq);
        let ciphertext = aead_seal(key, &nonce, &header_bytes, plaintext_cbor)?;

        let mut raw = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        raw.extend_from_slice(&header_bytes);
        raw.extend_from_slice(&ciphertext);
        Ok(raw)
    }

    pub fn decode_raw(raw: &[u8]) -> Result<Self, ProtoError> {
        if raw.len() < HEADER_LEN {
            return Err(ProtoError::TruncatedFrame {
                expected: HEADER_LEN,
                actual: raw.len(),
            });
        }
        let mut hdr_buf = [0u8; HEADER_LEN];
        hdr_buf.copy_from_slice(&raw[..HEADER_LEN]);
        let header = FrameHeader::from_bytes(&hdr_buf)?;
        let expected = HEADER_LEN + header.payload_len as usize;
        if raw.len() != expected {
            return Err(ProtoError::TruncatedFrame {
                expected,
                actual: raw.len(),
            });
        }
        Ok(Self {
            header,
            payload: raw[HEADER_LEN..].to_vec(),
        })
    }

    pub fn to_raw_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn open_encrypted(
        &self,
        key: &Secret32,
        seq: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        if !self.header.is_encrypted() {
            return Err(ProtoError::UnexpectedEncryptionFlag { expected: true });
        }
        let header_bytes = self.header.to_bytes();
        let nonce = make_aead_nonce(seq);
        aead_open(key, &nonce, &header_bytes, &self.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_secret32;

    #[test]
    fn frame_enforces_16kib_max_boundary() {
        let ok = Frame::encode_plain(MsgType::ClientHello, vec![0u8; MAX_PAYLOAD_LEN]).unwrap();
        let decoded = Frame::decode_raw(&ok).unwrap();
        assert_eq!(decoded.payload.len(), MAX_PAYLOAD_LEN);

        assert!(matches!(
            Frame::encode_plain(MsgType::ClientHello, vec![0u8; MAX_PAYLOAD_LEN + 1]),
            Err(ProtoError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn frame_rejects_bad_major_version_and_truncation() {
        let mut raw = Frame::encode_plain(MsgType::ClientHello, vec![1, 2, 3, 4]).unwrap();
        assert!(matches!(
            Frame::decode_raw(&raw[..raw.len() - 1]),
            Err(ProtoError::TruncatedFrame { .. })
        ));
        raw[2] = 2;
        assert!(matches!(
            Frame::decode_raw(&raw),
            Err(ProtoError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn encrypted_frame_binds_header_aad() {
        let key = generate_secret32();
        let mut raw =
            Frame::encode_encrypted(MsgType::AttestationSubmit, &key, 0, b"payload").unwrap();
        let frame = Frame::decode_raw(&raw).unwrap();
        assert_eq!(
            frame.open_encrypted(&key, 0).unwrap().as_slice(),
            b"payload"
        );
        assert!(frame.open_encrypted(&key, 1).is_err());

        // Flip minor version in header -> AAD mismatch
        raw[3] = 1;
        let bad = Frame::decode_raw(&raw).unwrap();
        assert!(bad.open_encrypted(&key, 0).is_err());
    }
}
