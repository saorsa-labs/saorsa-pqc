use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use serde::Serialize;

#[derive(Serialize)]
struct FixtureFile {
    fips204_version: String,
    vectors: Vec<VectorEntry>,
}

#[derive(Serialize)]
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

macro_rules! build_vector {
    ($mod_name:ident, $param_name:expr, $keygen_seed:expr, $sign_seed:expr, $message:expr, $ctx:expr) => {{
        let xi: [u8; 32] = $keygen_seed;
        let rnd: [u8; 32] = $sign_seed;

        let (pk, sk) = $mod_name::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.clone().into_bytes();
        let sk_bytes = sk.clone().into_bytes();
        let derived_pk_bytes = sk.get_public_key().into_bytes();
        assert_eq!(
            pk_bytes, derived_pk_bytes,
            "derived public key mismatch under 0.4.6 for {}",
            $param_name
        );
        assert_eq!(pk_bytes.len(), $mod_name::PK_LEN);
        assert_eq!(sk_bytes.len(), $mod_name::SK_LEN);

        let sig_empty = sk
            .try_sign_with_seed(&rnd, $message, b"")
            .expect("0.4.6 signing with empty ctx must succeed");
        assert_eq!(sig_empty.len(), $mod_name::SIG_LEN);
        assert!(
            pk.verify($message, &sig_empty, b""),
            "0.4.6 verification with empty ctx must succeed"
        );

        let sig_ctx = sk
            .try_sign_with_seed(&rnd, $message, $ctx)
            .expect("0.4.6 signing with non-empty ctx must succeed");
        assert_eq!(sig_ctx.len(), $mod_name::SIG_LEN);
        assert!(
            pk.verify($message, &sig_ctx, $ctx),
            "0.4.6 verification with non-empty ctx must succeed"
        );

        VectorEntry {
            parameter_set: $param_name.to_string(),
            pk_len: $mod_name::PK_LEN,
            sk_len: $mod_name::SK_LEN,
            sig_len: $mod_name::SIG_LEN,
            keygen_seed_hex: hex::encode(xi),
            sign_seed_hex: hex::encode(rnd),
            message_utf8: String::from_utf8_lossy($message).into_owned(),
            message_hex: hex::encode($message),
            context_utf8: String::from_utf8_lossy($ctx).into_owned(),
            context_hex: hex::encode($ctx),
            pk_hex: hex::encode(pk_bytes),
            sk_hex: hex::encode(sk_bytes),
            sig_empty_ctx_hex: hex::encode(sig_empty),
            sig_with_ctx_hex: hex::encode(sig_ctx),
        }
    }};
}

fn main() {
    let message =
        b"saorsa-pqc ML-DSA cross-version wire compatibility test vector (0.4.6 -> 0.5.1)";
    let ctx = b"saorsa-pqc-fips204-cross-version-ctx-v1";

    let vectors = vec![
        build_vector!(
            ml_dsa_44,
            "ML-DSA-44",
            [0x44u8; 32],
            [0x14u8; 32],
            message,
            ctx
        ),
        build_vector!(
            ml_dsa_65,
            "ML-DSA-65",
            [0x65u8; 32],
            [0x16u8; 32],
            message,
            ctx
        ),
        build_vector!(
            ml_dsa_87,
            "ML-DSA-87",
            [0x87u8; 32],
            [0x18u8; 32],
            message,
            ctx
        ),
    ];

    let fixture = FixtureFile {
        fips204_version: "0.4.6".to_string(),
        vectors,
    };

    let json = serde_json::to_string_pretty(&fixture).expect("JSON serialization must succeed");
    println!("{json}");
}
