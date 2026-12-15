//! Cross-version wire-compatibility tests between fips204 0.4.6 fixtures and fips204 0.5.1.

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use saorsa_pqc::api::sig::{MlDsa, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlDsaVariant};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::error::Error;

const FIXTURE_JSON: &str = include_str!("fixtures/fips204_046_mldsa_vectors.json");

#[derive(Deserialize)]
struct FixtureFile {
    fips204_version: String,
    vectors: Vec<VectorEntry>,
}

#[derive(Deserialize)]
struct VectorEntry {
    parameter_set: String,
    pk_len: usize,
    sk_len: usize,
    sig_len: usize,
    keygen_seed_hex: String,
    sign_seed_hex: String,
    message_utf8: String,
    message_hex: String,
    context_utf8: String,
    context_hex: String,
    pk_hex: String,
    sk_hex: String,
    sig_empty_ctx_hex: String,
    sig_with_ctx_hex: String,
}

fn decode_fixed<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], Box<dyn Error>> {
    let bytes = hex::decode(hex_str)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{label}: expected {N} bytes, got {len}").into())
}

fn flip_byte_at(bytes: &[u8], idx: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut mutated = bytes.to_vec();
    let byte = mutated
        .get_mut(idx)
        .ok_or_else(|| format!("index {idx} out of bounds for len {}", bytes.len()))?;
    *byte ^= 0x01;
    Ok(mutated)
}

fn flip_fixed_at<const N: usize>(bytes: &[u8; N], idx: usize) -> Result<[u8; N], Box<dyn Error>> {
    let mut mutated = *bytes;
    let byte = mutated
        .get_mut(idx)
        .ok_or_else(|| format!("index {idx} out of bounds for len {N}"))?;
    *byte ^= 0x01;
    Ok(mutated)
}

macro_rules! verify_cross_version_variant {
    ($mod_name:ident, $variant:expr, $entry:expr) => {{
        let entry = $entry;
        assert_eq!(entry.pk_len, $mod_name::PK_LEN);
        assert_eq!(entry.sk_len, $mod_name::SK_LEN);
        assert_eq!(entry.sig_len, $mod_name::SIG_LEN);

        let keygen_seed: [u8; 32] = decode_fixed(&entry.keygen_seed_hex, "keygen_seed")?;
        let sign_seed: [u8; 32] = decode_fixed(&entry.sign_seed_hex, "sign_seed")?;
        let message = hex::decode(&entry.message_hex)?;
        let context = hex::decode(&entry.context_hex)?;
        assert_eq!(
            String::from_utf8(message.clone())?,
            entry.message_utf8,
            "message UTF-8 mismatch"
        );
        assert_eq!(
            String::from_utf8(context.clone())?,
            entry.context_utf8,
            "context UTF-8 mismatch"
        );

        let pk_bytes: [u8; $mod_name::PK_LEN] = decode_fixed(&entry.pk_hex, "pk")?;
        let sk_bytes: [u8; $mod_name::SK_LEN] = decode_fixed(&entry.sk_hex, "sk")?;
        let sig_empty: [u8; $mod_name::SIG_LEN] =
            decode_fixed(&entry.sig_empty_ctx_hex, "sig_empty_ctx")?;
        let sig_ctx: [u8; $mod_name::SIG_LEN] =
            decode_fixed(&entry.sig_with_ctx_hex, "sig_with_ctx")?;

        // 1. Deserialize raw 0.4.6 keys under fips204 0.5.1
        let pk = $mod_name::PublicKey::try_from_bytes(pk_bytes)
            .map_err(|e| format!("PublicKey::try_from_bytes failed: {e}"))?;
        let sk = $mod_name::PrivateKey::try_from_bytes(sk_bytes)
            .map_err(|e| format!("PrivateKey::try_from_bytes failed: {e}"))?;

        // 2. Derived public key from stored secret key must match stored public key
        let derived_pk = sk.get_public_key();
        assert_eq!(
            derived_pk.clone().into_bytes(),
            pk_bytes,
            "derived public key mismatch for {}",
            entry.parameter_set
        );

        // 3. Seeded keygen under 0.5.1 must produce identical bytes to 0.4.6
        let (seed_pk, seed_sk) = $mod_name::KG::keygen_from_seed(&keygen_seed);
        assert_eq!(
            seed_pk.into_bytes(),
            pk_bytes,
            "seeded public key mismatch for {}",
            entry.parameter_set
        );
        assert_eq!(
            seed_sk.into_bytes(),
            sk_bytes,
            "seeded secret key mismatch for {}",
            entry.parameter_set
        );

        // 4. Stored 0.4.6 signatures must verify under 0.5.1 (fips204 + high-level API)
        assert!(
            pk.verify(&message, &sig_empty, b""),
            "0.4.6 empty-context signature failed to verify under 0.5.1 for {}",
            entry.parameter_set
        );
        assert!(
            derived_pk.verify(&message, &sig_empty, b""),
            "derived pk failed empty-context verification for {}",
            entry.parameter_set
        );
        assert!(
            pk.verify(&message, &sig_ctx, &context),
            "0.4.6 context signature failed to verify under 0.5.1 for {}",
            entry.parameter_set
        );
        assert!(
            derived_pk.verify(&message, &sig_ctx, &context),
            "derived pk failed context verification for {}",
            entry.parameter_set
        );

        let dsa = MlDsa::new($variant);
        let api_pk = MlDsaPublicKey::from_bytes($variant, &pk_bytes)?;
        let api_sk = MlDsaSecretKey::from_bytes($variant, &sk_bytes)?;
        let api_sig_empty = MlDsaSignature::from_bytes($variant, &sig_empty)?;
        let api_sig_ctx = MlDsaSignature::from_bytes($variant, &sig_ctx)?;

        assert!(dsa.verify(&api_pk, &message, &api_sig_empty)?);
        assert!(dsa.verify_with_context(&api_pk, &message, &api_sig_ctx, &context)?);

        // 5. Deterministic signing parity check
        let det_sig_empty = sk
            .try_sign_with_seed(&sign_seed, &message, b"")
            .map_err(|e| format!("deterministic sign (empty ctx) failed: {e}"))?;
        assert_eq!(
            det_sig_empty, sig_empty,
            "deterministic empty-ctx signature differed between 0.4.6 and 0.5.1 for {}",
            entry.parameter_set
        );

        let det_sig_ctx = sk
            .try_sign_with_seed(&sign_seed, &message, &context)
            .map_err(|e| format!("deterministic sign (with ctx) failed: {e}"))?;
        assert_eq!(
            det_sig_ctx, sig_ctx,
            "deterministic context signature differed between 0.4.6 and 0.5.1 for {}",
            entry.parameter_set
        );

        // 6. Re-signing with stored secret key under 0.5.1 must verify
        let resigned_empty = sk
            .try_sign(&message, b"")
            .map_err(|e| format!("try_sign (empty ctx) failed: {e}"))?;
        assert!(pk.verify(&message, &resigned_empty, b""));
        assert!(derived_pk.verify(&message, &resigned_empty, b""));

        let resigned_ctx = sk
            .try_sign(&message, &context)
            .map_err(|e| format!("try_sign (with ctx) failed: {e}"))?;
        assert!(pk.verify(&message, &resigned_ctx, &context));
        assert!(derived_pk.verify(&message, &resigned_ctx, &context));

        let api_resigned_empty = dsa.sign(&api_sk, &message)?;
        assert!(dsa.verify(&api_pk, &message, &api_resigned_empty)?);
        let api_resigned_ctx = dsa.sign_with_context(&api_sk, &message, &context)?;
        assert!(dsa.verify_with_context(&api_pk, &message, &api_resigned_ctx, &context)?);

        // 7. Tampered signatures must fail verification
        for idx in [0, $mod_name::SIG_LEN / 2, $mod_name::SIG_LEN - 1] {
            let bad_sig_empty = flip_fixed_at(&sig_empty, idx)?;
            assert!(
                !pk.verify(&message, &bad_sig_empty, b""),
                "tampered empty-ctx signature at byte {idx} verified for {}",
                entry.parameter_set
            );
            let bad_api_empty = MlDsaSignature::from_bytes($variant, &bad_sig_empty)?;
            assert!(!dsa.verify(&api_pk, &message, &bad_api_empty)?);

            let bad_sig_ctx = flip_fixed_at(&sig_ctx, idx)?;
            assert!(
                !pk.verify(&message, &bad_sig_ctx, &context),
                "tampered context signature at byte {idx} verified for {}",
                entry.parameter_set
            );
            let bad_api_ctx = MlDsaSignature::from_bytes($variant, &bad_sig_ctx)?;
            assert!(!dsa.verify_with_context(&api_pk, &message, &bad_api_ctx, &context)?);
        }

        // 8. Tampered messages must fail verification
        let bad_msg_first = flip_byte_at(&message, 0)?;
        let bad_msg_last = flip_byte_at(&message, message.len() - 1)?;
        let mut bad_msg_extra = message.clone();
        bad_msg_extra.push(0x00);

        for tampered_msg in [&bad_msg_first, &bad_msg_last, &bad_msg_extra] {
            assert!(!pk.verify(tampered_msg, &sig_empty, b""));
            assert!(!pk.verify(tampered_msg, &sig_ctx, &context));
            assert!(!dsa.verify(&api_pk, tampered_msg, &api_sig_empty)?);
            assert!(!dsa.verify_with_context(&api_pk, tampered_msg, &api_sig_ctx, &context)?);
        }

        // 9. Wrong context must fail verification
        assert!(!pk.verify(&message, &sig_ctx, b""));
        assert!(!pk.verify(&message, &sig_ctx, b"wrong-context"));
        assert!(!pk.verify(&message, &sig_empty, &context));
        assert!(!dsa.verify_with_context(&api_pk, &message, &api_sig_ctx, b"wrong-context")?);

        // 10. Different keypair's public key must fail verification
        let (other_pk, _) =
            $mod_name::try_keygen().map_err(|e| format!("keygen failed for negative test: {e}"))?;
        assert!(!other_pk.verify(&message, &sig_empty, b""));
        assert!(!other_pk.verify(&message, &sig_ctx, &context));
    }};
}

#[test]
fn test_fips204_051_length_constants_match_046() {
    assert_eq!(ml_dsa_44::PK_LEN, 1312);
    assert_eq!(ml_dsa_44::SK_LEN, 2560);
    assert_eq!(ml_dsa_44::SIG_LEN, 2420);
    assert_eq!(MlDsaVariant::MlDsa44.public_key_size(), ml_dsa_44::PK_LEN);
    assert_eq!(MlDsaVariant::MlDsa44.secret_key_size(), ml_dsa_44::SK_LEN);
    assert_eq!(MlDsaVariant::MlDsa44.signature_size(), ml_dsa_44::SIG_LEN);

    assert_eq!(ml_dsa_65::PK_LEN, 1952);
    assert_eq!(ml_dsa_65::SK_LEN, 4032);
    assert_eq!(ml_dsa_65::SIG_LEN, 3309);
    assert_eq!(MlDsaVariant::MlDsa65.public_key_size(), ml_dsa_65::PK_LEN);
    assert_eq!(MlDsaVariant::MlDsa65.secret_key_size(), ml_dsa_65::SK_LEN);
    assert_eq!(MlDsaVariant::MlDsa65.signature_size(), ml_dsa_65::SIG_LEN);

    assert_eq!(ml_dsa_87::PK_LEN, 2592);
    assert_eq!(ml_dsa_87::SK_LEN, 4896);
    assert_eq!(ml_dsa_87::SIG_LEN, 4627);
    assert_eq!(MlDsaVariant::MlDsa87.public_key_size(), ml_dsa_87::PK_LEN);
    assert_eq!(MlDsaVariant::MlDsa87.secret_key_size(), ml_dsa_87::SK_LEN);
    assert_eq!(MlDsaVariant::MlDsa87.signature_size(), ml_dsa_87::SIG_LEN);
}

#[test]
fn test_fips204_046_fixtures_verify_and_resign_under_051() -> Result<(), Box<dyn Error>> {
    let fixture: FixtureFile = serde_json::from_str(FIXTURE_JSON)?;
    assert_eq!(fixture.fips204_version, "0.4.6");
    assert_eq!(fixture.vectors.len(), 3);

    let mut seen = BTreeSet::new();
    for entry in &fixture.vectors {
        assert!(
            seen.insert(entry.parameter_set.as_str()),
            "duplicate parameter set {}",
            entry.parameter_set
        );
        match entry.parameter_set.as_str() {
            "ML-DSA-44" => verify_cross_version_variant!(ml_dsa_44, MlDsaVariant::MlDsa44, entry),
            "ML-DSA-65" => verify_cross_version_variant!(ml_dsa_65, MlDsaVariant::MlDsa65, entry),
            "ML-DSA-87" => verify_cross_version_variant!(ml_dsa_87, MlDsaVariant::MlDsa87, entry),
            other => return Err(format!("unexpected parameter_set: {other}").into()),
        }
    }

    assert!(seen.contains("ML-DSA-44"));
    assert!(seen.contains("ML-DSA-65"));
    assert!(seen.contains("ML-DSA-87"));

    Ok(())
}
