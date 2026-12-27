//! Pure wire framing, cryptography, Shamir M-of-N split-secret math, handshake state machines,
//! and signed dead-man canary verification for LAN Lock protocol v1.0.

pub mod canary;
pub mod crypto;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod messages;
pub mod shamir;

#[cfg(test)]
mod boundary_tests {
    use crate::{
        crypto::{generate_ed25519_keypair, generate_nonce, generate_secret32, x25519_generate},
        error::{ProtoError, CAP_CORE_UNLOCK_V1},
        frame::{Frame, MsgType, MAX_PAYLOAD_LEN},
        handshake::{
            compute_transcript_1, derive_server_session_ciphers, sign_attestation_submit,
            sign_duress_token, sign_server_challenge, verify_attestation_submit,
            verify_duress_token, verify_server_challenge, ChallengeCache,
        },
        messages::{
            AttestationBundle, AttestationSubmit, ClientHello, DuressActionCode, HardwareSignals,
            LocalLanSignals, ServerChallenge,
        },
        shamir::{derive_luks_unlock_key, reconstruct_remote_secret, split_remote_secret},
    };
    use std::time::Duration;

    #[test]
    fn full_handshake_and_duress_token_roundtrip() {
        let server_sk = generate_ed25519_keypair();
        let client_sk = generate_ed25519_keypair();
        let (c_eph_sk, c_eph_pk) = x25519_generate();
        let (s_eph_sk, s_eph_pk) = x25519_generate();

        let cid = [0x42u8; 16];
        let c_nonce = generate_nonce();
        let s_nonce = generate_nonce();

        let hello = ClientHello {
            client_id: cid,
            client_ephemeral_pk: c_eph_pk,
            client_nonce: c_nonce,
            requested_caps: CAP_CORE_UNLOCK_V1,
            share_epoch: 1,
        };
        let raw_hello = Frame::encode_plain(MsgType::ClientHello, hello.encode().unwrap()).unwrap();

        let mut chal = ServerChallenge {
            server_id: "srv-1".to_string(),
            server_ephemeral_pk: s_eph_pk,
            server_nonce: s_nonce,
            negotiated_caps: CAP_CORE_UNLOCK_V1,
            server_sig: [0u8; 64],
        };
        sign_server_challenge(&server_sk, &raw_hello, &mut chal).unwrap();
        let raw_chal =
            Frame::encode_plain(MsgType::ServerChallenge, chal.encode().unwrap()).unwrap();

        verify_server_challenge(&server_sk.verifying_key(), &raw_hello, &chal).unwrap();
        let t1 = compute_transcript_1(&raw_hello, &raw_chal);

        let mut c_cipher = derive_server_session_ciphers(&c_eph_sk, &s_eph_pk, &t1, true).unwrap();
        let mut s_cipher = derive_server_session_ciphers(&s_eph_sk, &c_eph_pk, &t1, false).unwrap();

        let bundle = AttestationBundle {
            client_id: cid,
            server_nonce: s_nonce,
            enrolled_interface: "eth0".to_string(),
            hardware: HardwareSignals::default(),
            local_lan: LocalLanSignals::default(),
            external_net: vec![],
            offsite_canaries: vec![],
        };
        let submit = sign_attestation_submit(&client_sk, &t1, bundle).unwrap();
        let enc = c_cipher
            .seal_frame(MsgType::AttestationSubmit, &submit.encode().unwrap())
            .unwrap();
        let decoded_frame = Frame::decode_raw(&enc).unwrap();
        let pt = s_cipher.open_frame(&decoded_frame).unwrap();
        let dec_submit = AttestationSubmit::decode(&pt).unwrap();
        verify_attestation_submit(&client_sk.verifying_key(), &t1, &dec_submit).unwrap();

        // Duress token verification + wrong-nonce rejection
        let tok = sign_duress_token(
            &server_sk,
            DuressActionCode::RevokeAutoSlot,
            cid,
            c_nonce,
            s_nonce,
            1,
        )
        .unwrap();
        verify_duress_token(&server_sk.verifying_key(), &cid, &c_nonce, &s_nonce, &tok).unwrap();
        let wrong_nonce = generate_nonce();
        assert!(verify_duress_token(
            &server_sk.verifying_key(),
            &cid,
            &wrong_nonce,
            &s_nonce,
            &tok
        )
        .is_err());
    }

    #[test]
    fn challenge_cache_enforces_single_use_and_monotonic_ttl() {
        let mut cache = ChallengeCache::new(Duration::from_millis(50));
        let n1 = generate_nonce();
        let n2 = generate_nonce();
        cache.insert(n1, 100u32);
        cache.insert(n2, 200u32);
        assert_eq!(cache.consume(&n1).unwrap(), 100);
        // Replay must fail
        assert!(matches!(cache.consume(&n1), Err(ProtoError::NonceInvalid)));
        std::thread::sleep(Duration::from_millis(60));
        // Expired must fail
        assert!(matches!(cache.consume(&n2), Err(ProtoError::NonceInvalid)));
    }

    #[test]
    fn edge_thresholds_and_max_frame_boundaries() {
        let local = generate_secret32();
        let remote = generate_secret32();
        let cid = [0x99u8; 16];
        let expected = derive_luks_unlock_key(&local, &remote, &cid, "vol-1", 7).unwrap();

        for (m, n) in [(1, 1), (1, 2), (3, 5), (16, 16)] {
            let shares = split_remote_secret(&remote, m, n).unwrap();
            let refs: Vec<(u8, &crate::crypto::Secret32)> = shares
                .iter()
                .take(m as usize)
                .map(|(i, s)| (*i, s))
                .collect();
            let rec = reconstruct_remote_secret(&refs, m).unwrap();
            let k = derive_luks_unlock_key(&local, &rec, &cid, "vol-1", 7).unwrap();
            assert!(k.ct_eq(&expected));
        }

        // Exact 16 KiB boundary vs 16 KiB + 1
        assert!(Frame::encode_plain(MsgType::RelayRequest, vec![0xAA; MAX_PAYLOAD_LEN]).is_ok());
        assert!(matches!(
            Frame::encode_plain(MsgType::RelayRequest, vec![0xAA; MAX_PAYLOAD_LEN + 1]),
            Err(ProtoError::FrameTooLarge(_))
        ));
    }
}
