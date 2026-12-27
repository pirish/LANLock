use std::collections::HashSet;

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{crypto::Secret32, error::ProtoError};

pub const MAX_BEACONS: u8 = 16;
const LUKS_HKDF_INFO: &[u8] = b"lanlock-v1-luks-unlock";

/// Multiplication in GF(2^8) with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi_bit_set = (a & 0x80) != 0;
        a <<= 1;
        if hi_bit_set {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(2^8) via Fermat's Little Theorem: a^254 = a^-1 for a != 0.
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "cannot invert zero in GF(2^8)");
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf_mul(a, gf_inv(b))
}

/// Split a 32-byte remote beacon secret `R_beacon` into `N` shares with threshold `M`
/// (`1 <= M <= N <= 16`) over GF(2^8).
pub fn split_remote_secret(
    secret: &Secret32,
    threshold_m: u8,
    total_n: u8,
) -> Result<Vec<(u8, Secret32)>, ProtoError> {
    if threshold_m == 0 || total_n == 0 || threshold_m > total_n || total_n > MAX_BEACONS {
        return Err(ProtoError::InvalidShamirParams {
            m: threshold_m,
            n: total_n,
        });
    }

    let mut shares = vec![Zeroizing::new([0u8; 32]); total_n as usize];
    let degree = (threshold_m - 1) as usize;
    let mut coeffs = Zeroizing::new(vec![0u8; degree]);

    for byte_idx in 0..32 {
        let s0 = secret.as_bytes()[byte_idx];
        if degree > 0 {
            OsRng.fill_bytes(&mut coeffs);
        }
        for (idx, share_buf) in shares.iter_mut().enumerate() {
            let x = (idx + 1) as u8;
            // Horner's method: f(x) = s0 + c_1*x + ... + c_{M-1}*x^{M-1}
            let mut y = 0u8;
            for &c in coeffs.iter().rev() {
                y = gf_mul(y, x) ^ c;
            }
            y = gf_mul(y, x) ^ s0;
            share_buf[byte_idx] = y;
        }
    }

    Ok(shares
        .into_iter()
        .enumerate()
        .map(|(idx, buf)| ((idx + 1) as u8, Secret32::new(*buf)))
        .collect())
}

/// Reconstruct the 32-byte remote beacon secret `R_beacon` from at least `threshold_m`
/// distinct `(share_index, share_bytes)` pairs using Lagrange interpolation at x = 0.
pub fn reconstruct_remote_secret(
    shares: &[(u8, &Secret32)],
    threshold_m: u8,
) -> Result<Secret32, ProtoError> {
    if threshold_m == 0 || threshold_m > MAX_BEACONS {
        return Err(ProtoError::InvalidShamirParams {
            m: threshold_m,
            n: shares.len() as u8,
        });
    }
    if shares.len() < threshold_m as usize {
        return Err(ProtoError::InvalidShares(format!(
            "need at least {threshold_m} beacon shares, got {}",
            shares.len()
        )));
    }

    let subset = &shares[..threshold_m as usize];
    let mut seen = HashSet::with_capacity(subset.len());
    for &(x, _) in subset {
        if x == 0 || x > MAX_BEACONS {
            return Err(ProtoError::InvalidShares(format!(
                "share index {x} out of valid range 1..={MAX_BEACONS}"
            )));
        }
        if !seen.insert(x) {
            return Err(ProtoError::InvalidShares(format!(
                "duplicate share index {x}"
            )));
        }
    }

    // Precompute Lagrange basis weights L_j(0) = prod_{k != j} (x_k / (x_k ^ x_j))
    let mut weights = Vec::with_capacity(subset.len());
    for (j, &(xj, _)) in subset.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (k, &(xk, _)) in subset.iter().enumerate() {
            if k != j {
                num = gf_mul(num, xk);
                den = gf_mul(den, xk ^ xj);
            }
        }
        weights.push(gf_div(num, den));
    }

    let mut out = Zeroizing::new([0u8; 32]);
    for byte_idx in 0..32 {
        let mut acc = 0u8;
        for (j, &(_, share)) in subset.iter().enumerate() {
            acc ^= gf_mul(share.as_bytes()[byte_idx], weights[j]);
        }
        out[byte_idx] = acc;
    }

    Ok(Secret32::new(*out))
}

/// Derive the per-volume LUKS unlock key in client volatile memory from the local server share
/// (`S_local`) and reconstructed remote beacon secret (`R_beacon`):
/// `K_luks = HKDF-SHA256(ikm = S_local || R_beacon, salt = client_id || volume_uuid || epoch_be, info = "lanlock-v1-luks-unlock")`.
pub fn derive_luks_unlock_key(
    local_share: &Secret32,
    remote_secret: &Secret32,
    client_id: &[u8; 16],
    volume_uuid: &str,
    share_epoch: u64,
) -> Result<Secret32, ProtoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(local_share.as_bytes());
    ikm[32..].copy_from_slice(remote_secret.as_bytes());

    let mut salt = Vec::with_capacity(16 + volume_uuid.len() + 8);
    salt.extend_from_slice(client_id);
    salt.extend_from_slice(volume_uuid.as_bytes());
    salt.extend_from_slice(&share_epoch.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), &*ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(LUKS_HKDF_INFO, out.as_mut())
        .map_err(|_| ProtoError::Crypto("HKDF expand for LUKS key failed".to_string()))?;
    Ok(Secret32::new(*out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_secret32;

    #[test]
    fn shamir_split_and_reconstruct_all_thresholds() {
        for (m, n) in [(1, 1), (1, 2), (2, 3), (3, 5), (16, 16)] {
            let secret = generate_secret32();
            let shares = split_remote_secret(&secret, m, n).unwrap();
            assert_eq!(shares.len(), n as usize);

            // Any M shares reconstruct the exact secret.
            let subset_first: Vec<(u8, &Secret32)> = shares
                .iter()
                .take(m as usize)
                .map(|(i, s)| (*i, s))
                .collect();
            let rec1 = reconstruct_remote_secret(&subset_first, m).unwrap();
            assert!(rec1.ct_eq(&secret), "failed for {m}-of-{n} first subset");

            let subset_last: Vec<(u8, &Secret32)> = shares
                .iter()
                .rev()
                .take(m as usize)
                .map(|(i, s)| (*i, s))
                .collect();
            let rec2 = reconstruct_remote_secret(&subset_last, m).unwrap();
            assert!(rec2.ct_eq(&secret), "failed for {m}-of-{n} last subset");

            // Fewer than M shares must fail.
            if m > 1 {
                let too_few: Vec<(u8, &Secret32)> = shares
                    .iter()
                    .take((m - 1) as usize)
                    .map(|(i, s)| (*i, s))
                    .collect();
                assert!(reconstruct_remote_secret(&too_few, m).is_err());
            }
        }
    }

    #[test]
    fn shamir_rejects_duplicate_indices() {
        let secret = generate_secret32();
        let shares = split_remote_secret(&secret, 2, 3).unwrap();
        let dup = vec![(shares[0].0, &shares[0].1), (shares[0].0, &shares[0].1)];
        assert!(reconstruct_remote_secret(&dup, 2).is_err());
    }

    #[test]
    fn luks_key_requires_both_local_and_remote_shares_and_binds_volume() {
        let local = generate_secret32();
        let remote = generate_secret32();
        let wrong_remote = generate_secret32();
        let cid = [0x11u8; 16];

        let k1 = derive_luks_unlock_key(&local, &remote, &cid, "vol-root", 1).unwrap();
        let k1_again = derive_luks_unlock_key(&local, &remote, &cid, "vol-root", 1).unwrap();
        let k_wrong = derive_luks_unlock_key(&local, &wrong_remote, &cid, "vol-root", 1).unwrap();
        let k_vol2 = derive_luks_unlock_key(&local, &remote, &cid, "vol-data", 1).unwrap();

        assert!(k1.ct_eq(&k1_again));
        assert!(!k1.ct_eq(&k_wrong));
        assert!(!k1.ct_eq(&k_vol2));
    }
}
