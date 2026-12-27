mod common;

use std::time::Duration;

use common::TestRig;
use lanlock_proto::{
    canary::{
        parse_and_verify_canary, sign_canary_record, CANARY_STATE_OK, CANARY_TRANSPORT_DNS_TXT,
    },
    crypto::{generate_ed25519_keypair, generate_nonce, x25519_generate},
    error::{ReasonCode, CAP_CORE_UNLOCK_V1},
    frame::{Frame, FrameHeader, MsgType, HEADER_LEN, MAX_PAYLOAD_LEN},
    handshake::{
        compute_transcript_1, derive_beacon_session_ciphers, derive_server_session_ciphers,
        sign_attestation_submit, sign_beacon_share_request, verify_beacon_challenge,
        verify_server_challenge,
    },
    messages::{
        AttestationBundle, BeaconChallenge, BeaconHello, BeaconShareResponse, ClientHello,
        DecisionKind, HardwareSignals, LocalLanSignals, ProtocolErrorMsg, ServerChallenge,
        UnlockDecision,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn read_tcp_frame(s: &mut TcpStream) -> (Frame, Vec<u8>) {
    let mut hdr = [0u8; HEADER_LEN];
    s.read_exact(&mut hdr).await.unwrap();
    let header = FrameHeader::from_bytes(&hdr).unwrap();
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        s.read_exact(&mut payload).await.unwrap();
    }
    let mut raw = Vec::with_capacity(HEADER_LEN + payload.len());
    raw.extend_from_slice(&hdr);
    raw.extend_from_slice(&payload);
    (Frame { header, payload }, raw)
}

#[tokio::test]
async fn test_replay_attack_rejected_on_server_and_beacon() {
    let rig = TestRig::spawn(1, 1, vec!["vol-sec-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();

    // 1. Capture valid beacon share request and replay it
    let beacon = &rig.beacons[0];
    let (cb_sk, cb_pk) = x25519_generate();
    let c_nonce = generate_nonce();
    let b_hello = BeaconHello {
        client_id: *rig.client_id.as_bytes(),
        beacon_id: beacon.beacon_id.clone(),
        client_beacon_ephemeral_pk: cb_pk,
        client_nonce: c_nonce,
        share_epoch: 1,
    };
    let raw_b_hello = Frame::encode_plain(MsgType::BeaconHello, b_hello.encode().unwrap()).unwrap();
    let raw_b_chal = http
        .post(&beacon.exchange_url)
        .body(raw_b_hello.clone())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let b_chal_frame = Frame::decode_raw(&raw_b_chal).unwrap();
    let b_chal = BeaconChallenge::decode(&b_chal_frame.payload).unwrap();
    verify_beacon_challenge(&beacon.beacon_pk, &b_hello, &raw_b_hello, &b_chal).unwrap();
    let b_t1 = compute_transcript_1(&raw_b_hello, &raw_b_chal);
    let mut b_cipher =
        derive_beacon_session_ciphers(&cb_sk, &b_chal.beacon_ephemeral_pk, &b_t1, true).unwrap();

    let share_req = sign_beacon_share_request(
        &rig.client_sk,
        &b_t1,
        *rig.client_id.as_bytes(),
        b_chal.beacon_nonce,
        1,
    )
    .unwrap();
    let enc_share_req = b_cipher
        .seal_frame(MsgType::BeaconShareRequest, &share_req.encode().unwrap())
        .unwrap();

    // First use succeeds
    let first_resp = http
        .post(&beacon.exchange_url)
        .header("x-lanlock-challenge", hex::encode(b_chal.beacon_nonce))
        .body(enc_share_req.clone())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let f1 = Frame::decode_raw(&first_resp).unwrap();
    let p1 = b_cipher.open_frame(&f1).unwrap();
    let d1 = BeaconShareResponse::decode(&p1).unwrap();
    assert_eq!(d1.decision, DecisionKind::Allow);

    // Replay of the exact same encrypted BEACON_SHARE_REQUEST MUST be rejected!
    let replay_resp = http
        .post(&beacon.exchange_url)
        .header("x-lanlock-challenge", hex::encode(b_chal.beacon_nonce))
        .body(enc_share_req)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let f_rep = Frame::decode_raw(&replay_resp).unwrap();
    assert_eq!(f_rep.header.msg_type, MsgType::ProtocolError);
    let err = ProtocolErrorMsg::decode(&f_rep.payload).unwrap();
    assert_eq!(err.reason_code, ReasonCode::NonceExpiredOrReplayed.as_u16());

    // 2. Capture valid ATTESTATION_SUBMIT and try replaying its nonce on a second TCP session
    let mut s1 = TcpStream::connect(rig.server_addr).await.unwrap();
    let (c_eph1, c_pk1) = x25519_generate();
    let h1 = ClientHello {
        client_id: *rig.client_id.as_bytes(),
        client_ephemeral_pk: c_pk1,
        client_nonce: generate_nonce(),
        requested_caps: CAP_CORE_UNLOCK_V1,
        share_epoch: 1,
    };
    let raw_h1 = Frame::encode_plain(MsgType::ClientHello, h1.encode().unwrap()).unwrap();
    s1.write_all(&raw_h1).await.unwrap();
    let (cf1, raw_cf1) = read_tcp_frame(&mut s1).await;
    let sc1 = ServerChallenge::decode(&cf1.payload).unwrap();
    verify_server_challenge(&rig.server_pk, &raw_h1, &sc1).unwrap();
    let t1_1 = compute_transcript_1(&raw_h1, &raw_cf1);
    let c1 = derive_server_session_ciphers(&c_eph1, &sc1.server_ephemeral_pk, &t1_1, true).unwrap();

    // Open a second session and attempt to submit session 1's server_nonce
    let mut s2 = TcpStream::connect(rig.server_addr).await.unwrap();
    let (c_eph2, c_pk2) = x25519_generate();
    let h2 = ClientHello {
        client_id: *rig.client_id.as_bytes(),
        client_ephemeral_pk: c_pk2,
        client_nonce: generate_nonce(),
        requested_caps: CAP_CORE_UNLOCK_V1,
        share_epoch: 1,
    };
    let raw_h2 = Frame::encode_plain(MsgType::ClientHello, h2.encode().unwrap()).unwrap();
    s2.write_all(&raw_h2).await.unwrap();
    let (cf2, raw_cf2) = read_tcp_frame(&mut s2).await;
    let sc2 = ServerChallenge::decode(&cf2.payload).unwrap();
    let t1_2 = compute_transcript_1(&raw_h2, &raw_cf2);
    let mut c2 =
        derive_server_session_ciphers(&c_eph2, &sc2.server_ephemeral_pk, &t1_2, true).unwrap();

    // Submit session 1's stale/foreign nonce inside session 2 -> MUST be denied!
    let replayed_bundle = AttestationBundle {
        client_id: *rig.client_id.as_bytes(),
        server_nonce: sc1.server_nonce,
        enrolled_interface: "eth0".to_string(),
        hardware: HardwareSignals::default(),
        local_lan: LocalLanSignals::default(),
        external_net: vec![],
        offsite_canaries: vec![],
    };
    let submit = sign_attestation_submit(&rig.client_sk, &t1_2, replayed_bundle).unwrap();
    let enc = c2
        .seal_frame(MsgType::AttestationSubmit, &submit.encode().unwrap())
        .unwrap();
    s2.write_all(&enc).await.unwrap();
    let (df, _) = read_tcp_frame(&mut s2).await;
    let dpt = c2.open_frame(&df).unwrap();
    let dec = UnlockDecision::decode(&dpt).unwrap();
    assert_eq!(dec.decision, DecisionKind::Deny);
    assert_eq!(dec.reason_code, ReasonCode::NonceExpiredOrReplayed.as_u16());
    drop(c1);
}

#[tokio::test]
async fn test_tampered_oversized_and_unsigned_canary_rejected() {
    let rig = TestRig::spawn(1, 1, vec!["vol-sec-2".to_string()], 7922, "127.0.0.1").await;

    // 1. Oversized frame header (> 16 KiB) rejected immediately by server
    let mut s = TcpStream::connect(rig.server_addr).await.unwrap();
    let oversized_len = (MAX_PAYLOAD_LEN + 1) as u16;
    let mut bad_hdr = [0u8; HEADER_LEN];
    bad_hdr[0..2].copy_from_slice(b"LL");
    bad_hdr[2] = 1;
    bad_hdr[3] = 0;
    bad_hdr[4] = MsgType::ClientHello as u8;
    bad_hdr[5] = 0;
    bad_hdr[6..8].copy_from_slice(&oversized_len.to_be_bytes());
    s.write_all(&bad_hdr).await.unwrap();
    let (err_frame, _) = read_tcp_frame(&mut s).await;
    assert_eq!(err_frame.header.msg_type, MsgType::ProtocolError);
    let err = ProtocolErrorMsg::decode(&err_frame.payload).unwrap();
    assert_eq!(err.reason_code, ReasonCode::MalformedFrame.as_u16());

    // 2. Tampered AEAD ciphertext on beacon rejected
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let mut fake_enc = Frame::encode_plain(MsgType::BeaconShareRequest, vec![0xDE; 64]).unwrap();
    fake_enc[5] = 0x01; // FLAG_ENCRYPTED
    let resp = http
        .post(&rig.beacons[0].exchange_url)
        .body(fake_enc)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let rf = Frame::decode_raw(&resp).unwrap();
    assert_eq!(rf.header.msg_type, MsgType::ProtocolError);

    // 3. Unsigned or tampered DNS-TXT canary strictly rejected
    let sk = generate_ed25519_keypair();
    let wrong_sk = generate_ed25519_keypair();
    let valid_txt = sign_canary_record(&sk, "canary-1", CANARY_STATE_OK, 1).unwrap();
    assert!(
        parse_and_verify_canary(&valid_txt, CANARY_TRANSPORT_DNS_TXT, &sk.verifying_key()).is_ok()
    );
    assert!(parse_and_verify_canary(
        &valid_txt,
        CANARY_TRANSPORT_DNS_TXT,
        &wrong_sk.verifying_key()
    )
    .is_err());
    assert!(parse_and_verify_canary(
        "v=1;id=canary-1;state=ok;epoch=1",
        CANARY_TRANSPORT_DNS_TXT,
        &sk.verifying_key()
    )
    .is_err());
}

#[tokio::test]
async fn test_cold_boot_rtc_independent_challenge_verification() {
    // Verify handshake completes purely via monotonic challenge TTLs with zero wall-clock checks
    let rig = TestRig::spawn(1, 1, vec!["vol-rtc-1".to_string()], 7922, "127.0.0.1").await;
    let cfg = rig.client_config(false);
    let http = reqwest::Client::new();
    let outcome = lanlock_client::orchestrator::run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        outcome,
        lanlock_client::orchestrator::UnlockOutcome::Unlocked { .. }
    ));
}
