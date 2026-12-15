//! Cross-version wire-compatibility tests between fips204 0.4.6 fixtures and fips204 0.5.1.

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use saorsa_pqc::api::sig::{MlDsa, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlDsaVariant};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::error::Error;

const FIXTURE_JSON: &str = include_str!("fixtures/fips204_046_mldsa_vectors.json");
const COMPAT_TEST_STACK_SIZE: usize = 32 * 1024 * 1024;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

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

fn decode_fixed<const N: usize>(hex_str: &str, label: &str) -> TestResult<[u8; N]> {
    let bytes = hex::decode(hex_str)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{label}: expected {N} bytes, got {len}").into())
}

fn decode_fixed_boxed<const N: usize>(hex_str: &str, label: &str) -> TestResult<Box<[u8; N]>> {
    let bytes = hex::decode(hex_str)?.into_boxed_slice();
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{label}: expected {N} bytes, got {len}").into())
}

fn flip_byte_at(bytes: &[u8], idx: usize) -> TestResult<Vec<u8>> {
    let mut mutated = bytes.to_vec();
    let byte = mutated
        .get_mut(idx)
        .ok_or_else(|| format!("index {idx} out of bounds for len {}", bytes.len()))?;
    *byte ^= 0x01;
    Ok(mutated)
}

fn flip_boxed_at<const N: usize>(bytes: &[u8; N], idx: usize) -> TestResult<Box<[u8; N]>> {
    let mut mutated: Box<[u8]> = bytes.to_vec().into_boxed_slice();
    let byte = mutated
        .get_mut(idx)
        .ok_or_else(|| format!("index {idx} out of bounds for len {N}"))?;
    *byte ^= 0x01;
    mutated
        .try_into()
        .map_err(|_| format!("failed to convert mutated buffer of len {N} to fixed box").into())
}

macro_rules! define_cross_version_verifier {
    ($helper_mod:ident, $mod_name:ident, $variant:expr) => {
        mod $helper_mod {
            use super::{
                decode_fixed, decode_fixed_boxed, flip_boxed_at, flip_byte_at, Error, KeyGen,
                MlDsa, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlDsaVariant, SerDes,
                Signer, TestResult, VectorEntry, Verifier, $mod_name,
            };

            struct DecodedFixture<'a> {
                parameter_set: &'a str,
                keygen_seed: &'a [u8; 32],
                sign_seed: &'a [u8; 32],
                message: &'a [u8],
                context: &'a [u8],
                pk_bytes: &'a [u8; $mod_name::PK_LEN],
                sk_bytes: &'a [u8; $mod_name::SK_LEN],
                sig_empty: &'a [u8; $mod_name::SIG_LEN],
                sig_ctx: &'a [u8; $mod_name::SIG_LEN],
            }

            #[inline(never)]
            fn parse_public_key(
                pk_bytes: &[u8; $mod_name::PK_LEN],
            ) -> TestResult<Box<$mod_name::PublicKey>> {
                Ok(Box::new(
                    $mod_name::PublicKey::try_from_bytes(*pk_bytes)
                        .map_err(|e| format!("PublicKey::try_from_bytes failed: {e}"))?,
                ))
            }

            #[inline(never)]
            fn parse_private_key(
                sk_bytes: &[u8; $mod_name::SK_LEN],
            ) -> TestResult<Box<$mod_name::PrivateKey>> {
                Ok(Box::new(
                    $mod_name::PrivateKey::try_from_bytes(*sk_bytes)
                        .map_err(|e| format!("PrivateKey::try_from_bytes failed: {e}"))?,
                ))
            }

            #[inline(never)]
            fn derive_public_key(sk: &$mod_name::PrivateKey) -> Box<$mod_name::PublicKey> {
                Box::new(sk.get_public_key())
            }

            #[inline(never)]
            fn check_derived_and_seeded_keygen(
                ctx: &DecodedFixture<'_>,
                derived_pk: &$mod_name::PublicKey,
            ) {
                // 2. Derived public key from stored secret key must match stored public key
                assert_eq!(
                    derived_pk.clone().into_bytes().as_slice(),
                    ctx.pk_bytes.as_slice(),
                    "derived public key mismatch for {}",
                    ctx.parameter_set
                );

                // 3. Seeded keygen under 0.5.1 must produce identical bytes to 0.4.6
                let (seed_pk, seed_sk) = $mod_name::KG::keygen_from_seed(ctx.keygen_seed);
                assert_eq!(
                    seed_pk.into_bytes().as_slice(),
                    ctx.pk_bytes.as_slice(),
                    "seeded public key mismatch for {}",
                    ctx.parameter_set
                );
                assert_eq!(
                    seed_sk.into_bytes().as_slice(),
                    ctx.sk_bytes.as_slice(),
                    "seeded secret key mismatch for {}",
                    ctx.parameter_set
                );
            }

            #[inline(never)]
            fn check_stored_signatures_low_level(
                ctx: &DecodedFixture<'_>,
                pk: &$mod_name::PublicKey,
                derived_pk: &$mod_name::PublicKey,
            ) {
                // 4. Stored 0.4.6 signatures must verify under 0.5.1 (low-level fips204)
                assert!(
                    pk.verify(ctx.message, ctx.sig_empty, b""),
                    "0.4.6 empty-context signature failed to verify under 0.5.1 for {}",
                    ctx.parameter_set
                );
                assert!(
                    derived_pk.verify(ctx.message, ctx.sig_empty, b""),
                    "derived pk failed empty-context verification for {}",
                    ctx.parameter_set
                );
                assert!(
                    pk.verify(ctx.message, ctx.sig_ctx, ctx.context),
                    "0.4.6 context signature failed to verify under 0.5.1 for {}",
                    ctx.parameter_set
                );
                assert!(
                    derived_pk.verify(ctx.message, ctx.sig_ctx, ctx.context),
                    "derived pk failed context verification for {}",
                    ctx.parameter_set
                );
            }

            #[inline(never)]
            fn check_deterministic_signature(
                parameter_set: &str,
                label: &str,
                sk: &$mod_name::PrivateKey,
                sign_seed: &[u8; 32],
                message: &[u8],
                context: &[u8],
                expected: &[u8; $mod_name::SIG_LEN],
            ) -> TestResult {
                // 5. Deterministic signing parity check
                let det_sig = sk
                    .try_sign_with_seed(sign_seed, message, context)
                    .map_err(|e| format!("deterministic sign ({label}) failed: {e}"))?;
                assert_eq!(
                    det_sig.as_slice(),
                    expected.as_slice(),
                    "deterministic {label} signature differed between 0.4.6 and 0.5.1 for {parameter_set}"
                );
                Ok(())
            }

            #[inline(never)]
            fn check_randomized_resign(
                label: &str,
                sk: &$mod_name::PrivateKey,
                pk: &$mod_name::PublicKey,
                derived_pk: &$mod_name::PublicKey,
                message: &[u8],
                context: &[u8],
            ) -> TestResult {
                // 6. Re-signing with stored secret key under 0.5.1 must verify (low-level fips204)
                let resigned = sk
                    .try_sign(message, context)
                    .map_err(|e| format!("try_sign ({label}) failed: {e}"))?;
                assert!(pk.verify(message, &resigned, context));
                assert!(derived_pk.verify(message, &resigned, context));
                Ok(())
            }

            #[inline(never)]
            fn check_high_level_api(ctx: &DecodedFixture<'_>) -> TestResult {
                let dsa = MlDsa::new($variant);
                let api_pk = MlDsaPublicKey::from_bytes($variant, ctx.pk_bytes)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                let api_sk = MlDsaSecretKey::from_bytes($variant, ctx.sk_bytes)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                let api_sig_empty = MlDsaSignature::from_bytes($variant, ctx.sig_empty)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                let api_sig_ctx = MlDsaSignature::from_bytes($variant, ctx.sig_ctx)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;

                assert!(dsa
                    .verify(&api_pk, ctx.message, &api_sig_empty)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);
                assert!(dsa
                    .verify_with_context(&api_pk, ctx.message, &api_sig_ctx, ctx.context)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);

                let api_resigned_empty = dsa
                    .sign(&api_sk, ctx.message)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                assert!(dsa
                    .verify(&api_pk, ctx.message, &api_resigned_empty)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);
                let api_resigned_ctx = dsa
                    .sign_with_context(&api_sk, ctx.message, ctx.context)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                assert!(dsa
                    .verify_with_context(&api_pk, ctx.message, &api_resigned_ctx, ctx.context)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);

                Ok(())
            }

            #[inline(never)]
            fn check_negative_cases(
                ctx: &DecodedFixture<'_>,
                pk: &$mod_name::PublicKey,
            ) -> TestResult {
                let dsa = MlDsa::new($variant);
                let api_pk = MlDsaPublicKey::from_bytes($variant, ctx.pk_bytes)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                let api_sig_empty = MlDsaSignature::from_bytes($variant, ctx.sig_empty)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                let api_sig_ctx = MlDsaSignature::from_bytes($variant, ctx.sig_ctx)
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;

                // 7. Tampered signatures must fail verification
                for idx in [0, $mod_name::SIG_LEN / 2, $mod_name::SIG_LEN - 1] {
                    let bad_sig_empty = flip_boxed_at(ctx.sig_empty, idx)?;
                    assert!(
                        !pk.verify(ctx.message, &bad_sig_empty, b""),
                        "tampered empty-ctx signature at byte {idx} verified for {}",
                        ctx.parameter_set
                    );
                    let bad_api_empty = MlDsaSignature::from_bytes($variant, &*bad_sig_empty)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                    assert!(!dsa
                        .verify(&api_pk, ctx.message, &bad_api_empty)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);

                    let bad_sig_ctx = flip_boxed_at(ctx.sig_ctx, idx)?;
                    assert!(
                        !pk.verify(ctx.message, &bad_sig_ctx, ctx.context),
                        "tampered context signature at byte {idx} verified for {}",
                        ctx.parameter_set
                    );
                    let bad_api_ctx = MlDsaSignature::from_bytes($variant, &*bad_sig_ctx)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?;
                    assert!(!dsa
                        .verify_with_context(&api_pk, ctx.message, &bad_api_ctx, ctx.context)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);
                }

                // 8. Tampered messages must fail verification
                let bad_msg_first = flip_byte_at(ctx.message, 0)?;
                let bad_msg_last = flip_byte_at(ctx.message, ctx.message.len() - 1)?;
                let mut bad_msg_extra = ctx.message.to_vec();
                bad_msg_extra.push(0x00);

                for tampered_msg in [&bad_msg_first, &bad_msg_last, &bad_msg_extra] {
                    assert!(!pk.verify(tampered_msg, ctx.sig_empty, b""));
                    assert!(!pk.verify(tampered_msg, ctx.sig_ctx, ctx.context));
                    assert!(!dsa
                        .verify(&api_pk, tampered_msg, &api_sig_empty)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);
                    assert!(!dsa
                        .verify_with_context(&api_pk, tampered_msg, &api_sig_ctx, ctx.context)
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);
                }

                // 9. Wrong context must fail verification
                assert!(!pk.verify(ctx.message, ctx.sig_ctx, b""));
                assert!(!pk.verify(ctx.message, ctx.sig_ctx, b"wrong-context"));
                assert!(!pk.verify(ctx.message, ctx.sig_empty, ctx.context));
                assert!(!dsa
                    .verify_with_context(&api_pk, ctx.message, &api_sig_ctx, b"wrong-context")
                    .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?);

                Ok(())
            }

            #[inline(never)]
            fn check_other_keypair(ctx: &DecodedFixture<'_>) -> TestResult {
                // 10. Different keypair's public key must fail verification
                let (other_pk, _) = $mod_name::try_keygen()
                    .map_err(|e| format!("keygen failed for negative test: {e}"))?;
                assert!(!other_pk.verify(ctx.message, ctx.sig_empty, b""));
                assert!(!other_pk.verify(ctx.message, ctx.sig_ctx, ctx.context));
                Ok(())
            }

            #[inline(never)]
            pub(super) fn verify(entry: &VectorEntry) -> TestResult {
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

                let pk_bytes: Box<[u8; $mod_name::PK_LEN]> =
                    decode_fixed_boxed(&entry.pk_hex, "pk")?;
                let sk_bytes: Box<[u8; $mod_name::SK_LEN]> =
                    decode_fixed_boxed(&entry.sk_hex, "sk")?;
                let sig_empty: Box<[u8; $mod_name::SIG_LEN]> =
                    decode_fixed_boxed(&entry.sig_empty_ctx_hex, "sig_empty_ctx")?;
                let sig_ctx: Box<[u8; $mod_name::SIG_LEN]> =
                    decode_fixed_boxed(&entry.sig_with_ctx_hex, "sig_with_ctx")?;

                let ctx = DecodedFixture {
                    parameter_set: &entry.parameter_set,
                    keygen_seed: &keygen_seed,
                    sign_seed: &sign_seed,
                    message: &message,
                    context: &context,
                    pk_bytes: &pk_bytes,
                    sk_bytes: &sk_bytes,
                    sig_empty: &sig_empty,
                    sig_ctx: &sig_ctx,
                };

                // 1. Deserialize raw 0.4.6 keys under fips204 0.5.1
                let pk = parse_public_key(ctx.pk_bytes)?;
                let sk = parse_private_key(ctx.sk_bytes)?;
                let derived_pk = derive_public_key(&sk);

                check_derived_and_seeded_keygen(&ctx, &derived_pk);
                check_stored_signatures_low_level(&ctx, &pk, &derived_pk);
                check_high_level_api(&ctx)?;
                check_deterministic_signature(
                    ctx.parameter_set,
                    "empty ctx",
                    &sk,
                    ctx.sign_seed,
                    ctx.message,
                    b"",
                    ctx.sig_empty,
                )?;
                check_deterministic_signature(
                    ctx.parameter_set,
                    "with ctx",
                    &sk,
                    ctx.sign_seed,
                    ctx.message,
                    ctx.context,
                    ctx.sig_ctx,
                )?;
                check_randomized_resign("empty ctx", &sk, &pk, &derived_pk, ctx.message, b"")?;
                check_randomized_resign(
                    "with ctx",
                    &sk,
                    &pk,
                    &derived_pk,
                    ctx.message,
                    ctx.context,
                )?;
                check_negative_cases(&ctx, &pk)?;
                check_other_keypair(&ctx)?;

                Ok(())
            }
        }
    };
}

define_cross_version_verifier!(ml_dsa_44_compat, ml_dsa_44, MlDsaVariant::MlDsa44);
define_cross_version_verifier!(ml_dsa_65_compat, ml_dsa_65, MlDsaVariant::MlDsa65);
define_cross_version_verifier!(ml_dsa_87_compat, ml_dsa_87, MlDsaVariant::MlDsa87);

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

fn run_fips204_046_fixtures_verify_and_resign_under_051() -> TestResult {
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
            "ML-DSA-44" => ml_dsa_44_compat::verify(entry)?,
            "ML-DSA-65" => ml_dsa_65_compat::verify(entry)?,
            "ML-DSA-87" => ml_dsa_87_compat::verify(entry)?,
            other => return Err(format!("unexpected parameter_set: {other}").into()),
        }
    }

    assert!(seen.contains("ML-DSA-44"));
    assert!(seen.contains("ML-DSA-65"));
    assert!(seen.contains("ML-DSA-87"));

    Ok(())
}

#[test]
fn test_fips204_046_fixtures_verify_and_resign_under_051() -> Result<(), Box<dyn Error>> {
    let handle = std::thread::Builder::new()
        .name("fips204-cross-version-compat".to_owned())
        .stack_size(COMPAT_TEST_STACK_SIZE)
        .spawn(run_fips204_046_fixtures_verify_and_resign_under_051)?;

    match handle.join() {
        Ok(result) => result.map_err(|err| -> Box<dyn Error> { err }),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}
