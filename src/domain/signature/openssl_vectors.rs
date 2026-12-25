//! Provider signatures made by OpenSSL 3.6, which shares no code with the
//! crates Hook verifies with. They keep a crate upgrade from changing which
//! signatures and keys Hook accepts.
//!
//! The private keys were thrown away; only public keys, signatures and a made-up
//! HMAC secret are here.

use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;
use time::macros::datetime;
use url::Url;

use super::{
    Expression, HookContext, PublicKey, PublicKeyError, RejectionReason, SecretEncoding,
    SignatureAlgorithm, SignatureConfig, SignatureEncoding, VerificationOutcome, verify,
};
use crate::domain::request::{CapturedRequest, CapturedRequestParts};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The body every signature below covers.
const BODY: &[u8] = br#"{"event":"provider.test","n":1}"#;
/// Ed25519 key.
const ED25519_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAXu1l0QPTHHTYBn/7neWQNzOWxeRgyiPzViaNInAfyQ4=
-----END PUBLIC KEY-----
";
const ED25519_SIGNATURE: &str = "\
     F88ipuKwMdjPc6OqpNWQr9WDq9IRhfD3lmsVmOt9AiauK4aChvNR+HM+gzD5geMhHAlfIfOe\
     9zy8tre4Z55DCg==";
/// P-256 key.
const P256_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELVwWwhU2wSQRwz2sUcvdKQrMz2/M
4eQdsk+5+Nqmq6ZxN4uC5bMvH5Hzafaqc3evo2NXR5aOqntW9E3VA0EdrA==
-----END PUBLIC KEY-----
";
/// One signature, with `s` in the lower half of the group order.
const P256_DER_LOW_S: &str = "\
     MEUCIQDBk9hLaj8vJzMS6pWBnGYVkv1AaEVk63O19Y77n2rt7gIgA051MuIvo0x2t1uUVUrE\
     iBDQJcBuITRPRWNGY27i/1w=";
const P256_RAW_LOW_S: &str = "\
     wZPYS2o/LyczEuqVgZxmFZL9QGhFZOtztfWO+59q7e4DTnUy4i+jTHa3W5RVSsSIENAlwG4h\
     NE9FY0ZjbuL/XA==";
/// The same signature with `n - s`: valid for ECDSA, and providers send it.
const P256_DER_HIGH_S: &str = "\
     MEYCIQDBk9hLaj8vJzMS6pWBnGYVkv1AaEVk63O19Y77n2rt7gIhAPyxiswd0Fy0iUika6q1\
     O3esFtTtOPZqNa5WhF+NgCX1";
const P256_RAW_HIGH_S: &str = "\
     wZPYS2o/LyczEuqVgZxmFZL9QGhFZOtztfWO+59q7e78sYrMHdBctIlIpGuqtTt3rBbU7Tj2\
     ajWuVoRfjYAl9Q==";
/// RSA key of 2,048 bits.
const RSA_2048_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqHaaPUPdnMeoYpMSc/Fv
zvu4PU+mxuFmQdsuqEOpbOEM6b/1pAhH0mz2rC2enBXs37l8fZUN4QEM4uho6EfN
OK7enskpEarhrF27ZGOkjYc1sUHMIyY4CZT8H90IAcd2DehUdSy/DsF1HlUvBBxu
QEH0JRoYPkh5+cVEoWGZAcTd5F4mt7E5Olnh8eyQGbT672+Bkw6O/nCLvW5p+zv6
CrYXdGbOFF0U5PnzfXrciAGYk3MKKFLS0f+1F4mGxVbtdpd08Z0ZLRz/EwNIs50g
4tBjj7NIUyOdm1Sg0r0aHN7BcKXZJqXLkjha852p36c5578SKyC+zDZ4lrIBCTrY
IwIDAQAB
-----END PUBLIC KEY-----
";
/// The same key as a PKCS#1 `RSA PUBLIC KEY`.
const RSA_2048_PKCS1_KEY: &str = "\
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAqHaaPUPdnMeoYpMSc/Fvzvu4PU+mxuFmQdsuqEOpbOEM6b/1pAhH
0mz2rC2enBXs37l8fZUN4QEM4uho6EfNOK7enskpEarhrF27ZGOkjYc1sUHMIyY4
CZT8H90IAcd2DehUdSy/DsF1HlUvBBxuQEH0JRoYPkh5+cVEoWGZAcTd5F4mt7E5
Olnh8eyQGbT672+Bkw6O/nCLvW5p+zv6CrYXdGbOFF0U5PnzfXrciAGYk3MKKFLS
0f+1F4mGxVbtdpd08Z0ZLRz/EwNIs50g4tBjj7NIUyOdm1Sg0r0aHN7BcKXZJqXL
kjha852p36c5578SKyC+zDZ4lrIBCTrYIwIDAQAB
-----END RSA PUBLIC KEY-----
";
const RSA_2048_SHA1: &str = "\
     krMPjH74qvzV6PjPGY2OrJdIS3JHOxET2mNEFJVHv4QzX5v6FBJnHQONQotLNcr4/0agNLvx\
     pXToOD/7mMekEhBLUNTlwkfcDNMJvgi+SrjZJyBQIcY2QaeZjO6vkmIK09fAmZHRxA5e7uFq\
     Y9mT96OkkQoKjiqKudfWCeDHA7uky37BeT7+8AdpJWvU2qE5nKboXEN/W0B7HqGAvB7MH0X6\
     Fp6GfFPSmob6ngVZS/FRrUrWueDkaBMK5BElSFy56vx9AHgIDa3cQQnXES1pEZpwWnv1U0NH\
     uEAH2ezP1oX4SA3kvAsNseqWiS/3nVSwUkOARcoUfLl0vOky2q+FQg==";
const RSA_2048_SHA256: &str = "\
     TSfoUkk0u4YLOe3jLbLAib/Us2Buh3NUhIO0PHxYplEF/APr+yBm5P9Gzvud1/yRGrVFnUtH\
     ZpT5cZTZULOYIWf2GOjYuAs6YG5OUgTxIbzb/hcYvSqnvWvKI47OG2Gi9GhJmGXrW/NG0RIA\
     +3pntdlPhGfMWRCrViVWGEQlGCSPDCkw+5ffxYihI/dUxrLHsbYBWTL90CQaetGup2LJ395d\
     nPnYjUGpLL/Eq9+EatjhoQ8Goln4pjhzq9mUpsrEyIm08pDpAm2GO84EmYkEl/iFEY9P78uF\
     bLAnh5RuHTm8PFWAthKmQA9hOZb0amo24nwFHrUkduRYz/fWu5KZxg==";
/// RSA key of 4,096 bits.
const RSA_4096_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAp/74pQanI5AF+jCZ3i1u
8jrUbalsWsVMgZGNd7Ra8IftgB2u2/oPzIUU19BPoqenYtrV80vOE1BEposAfutG
aTjqw5McyGhxcWEZJlH9PBM47VG+CG8664FmP2tKdMZgXn2JarysXKiMVcbpLuel
XSNGBCefvdSMxbWXxfdUtfRANdZeS5aovzv1WZTOqhEV8I7PFbXvvTKKjMvAvNzF
VBvaVaObJQoqkRAs/lwMcViObhAX9uVj+KGn8QMvVKXRguaoP/M147PejDJCjked
HS/EInPp8hoH5zMZ1Ti0/Sxky/B6kMx+GnuyUYqZQ7M/cpjnDLdnUbRAOMEbmXa2
+27IXKD1LrAzdb3T9uFLRB8avG9X8M/ZnBIl7M8JOk/+vXDoq+v5AopbgzYRmOvB
UJpKuoiZmDAdqOr7oNpz+HF53RAdbYrexsLOhz96KVZ9bpmdEJYIjgRkRrssVeEg
/xm3lowdKogUmkJ8PggdTg8Orm6wbSwEAOVgnJr9BAZIB38ORl4/DJR0aQpuFpne
BkZgvXtJywF6THcYV4lyVFvUIAklnjDn5o3PGnBpwVYLUMMhT/uO8ICeSIQmSDbi
xHtMUIlvGWU2ReRUVIjoc2rj4e2TS66Xl/CGQ1Ze0herjIgLJv3ZeF4h7Ova/od9
9c5xJz8Qf2Il9P4y9soQYyECAwEAAQ==
-----END PUBLIC KEY-----
";
const RSA_4096_SHA1: &str = "\
     VHIc0L6BdhZrFTV/Neiq8HwQUqXyuxDxCGcDRj+0urHVHsChmTFSEFbYT8NzEsVtsL+wypuz\
     FNIERnfjFOQNpGmG+zBOjNhQcu+y4l8eXbNxPHRuRS8dhjlMtNdqIcl841vw/PX93/+Pn9Z8\
     YUAYdYN3qqJZyd/ktEpaIDbeevMq+LteMOfdRu37t+4fsUCHubCPdc3js0aSNo/WsgTrXXVx\
     jIX0ouet5Nb8Vt6kHsw5wfMYJGlar/QXw1wjLVPZvciJer7Ed0gW1I/7WXD7h18edI8Mt69z\
     B8wxJ8MKJ2zV+j0N7mneyITzXcCajFJqN+G0BwQB4ILjXpgXfyFU+v4zMeWGSgfxO7BrfD8v\
     WDIqRMihhpjj7VWrzfQeHizlKg3l6bfY93dx8vv1KsH7mqhinVrml0OFdExR9Qyn9SuElgp7\
     RIT/Uz8R+5s4t6RbWUB3s37jEyvulFOvltusd/WNJxghrjFuMJZynOPAHQmKpo3gE9xPSLed\
     LBrgIN8FvW6th3MUY/Fn7Qtn0WrwJbZwvZUEYdY6bs1OloaB3TzOje5b/5KgBCnR7MIfnrMl\
     EqBidMNLuzt2fzphDERuG3Dzu6/rVFkYP6KlfiAL6In8+IyV5JrWZep50iq3UPel+644Q5am\
     rJLfaxrV0TX0FETPuNttX2E/itWk9FAU71g=";
const RSA_4096_SHA256: &str = "\
     Z2Zaw4kX+gsW4GO1sdCRu1v9vZNCbeGkRW4or51vPL+uvlUc2dMiJYd5+bYcqTH+4bC97FVk\
     pOo1/UNYqBVo14jNQBnp4SCW9OMOIa2HJqC1sz09HVekV5H3wqzHFtfy35iQPc4oiYKpcEHW\
     Fn7tnFnjcHJLIbxuXDeFg4swELewaeymSD+UB92WKkrAKbr2K2QKhTvoUzebJUaLx9pD/JKv\
     yTJYX5lA9U5G1o5lAMKMfFb5gvbzZp5YmY6Unhe5pWCiQh9FPDmu40DVNRN5y3Z9dzsfSALt\
     PK4ddU36g0esxtbO+EAvflYmvTBKfb9RijrQrBy1SxOxMAxje0yg7aQcPfpDoCY7eORVf561\
     kBEIoh+M4VWpABQVNfzb5Bk2PBh0/qrbMdphkiTZ3oDm2IAExOyE79F3J1uJnaVFnxzjjYlB\
     5WlT3lv0SuDSfPrgLwk4rEskY396VwMvZlXIeqZbFzG8+D+loNFoLqB353bf8fh7kwGjwxPZ\
     lZU6ePJHm2UfSCrLfJ+V6FKTwO/raL2XUqnLOZu95qNpmoaHcUdilKx8//3ArcVxMEBEof4f\
     rHq984f04WTinok70r3+Uoko7UOZ08d1G3K75SmcCBP3eoPgi1OFWwSYeHKQQ4c95hD7flwp\
     8ii9nCbdc+LW1Yby8GsPOqUhXyWMHW1FTxs=";

fn outcome(
    algorithm: SignatureAlgorithm,
    key: &str,
    signature: &str,
    body: &[u8],
) -> Result<VerificationOutcome, Box<dyn std::error::Error>> {
    let config = SignatureConfig {
        algorithm,
        payload: Expression::parse("request.raw_body_bytes")?,
        signature: Expression::parse(r#"request.headers["x-signature"]"#)?,
        signature_encoding: SignatureEncoding::Base64,
        secret_encoding: SecretEncoding::Utf8,
        public_key: algorithm.is_asymmetric().then(|| key.to_owned()),
    };
    let request = CapturedRequest::new(CapturedRequestParts {
        method: "POST".to_owned(),
        url: Url::parse("https://hook.example.test/silicon/si:cos/A1B2C3")?,
        headers: vec![("x-signature".to_owned(), signature.to_owned())],
        body: Bytes::copy_from_slice(body),
        remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        received_at: datetime!(2026-12-26 10:00 UTC),
    })?;
    let hook = HookContext {
        id: "018eb4ce-e57a-7d2c-8f9f-a35928ef91e1",
        url: "https://hook.example.test/silicon/si:cos/A1B2C3",
    };
    let secret = algorithm.uses_secret().then_some(key);
    let material = config.material(secret)?;
    Ok(verify(&config, &request, hook, &material))
}

#[test]
fn openssl_signatures_verify_and_tampered_bodies_do_not() -> TestResult {
    use SignatureAlgorithm::{EcdsaSha256, Ed25519, RsaSha1, RsaSha256};
    for (name, algorithm, key, signature) in [
        ("ed25519", Ed25519, ED25519_KEY, ED25519_SIGNATURE),
        ("p256 der low s", EcdsaSha256, P256_KEY, P256_DER_LOW_S),
        ("p256 raw low s", EcdsaSha256, P256_KEY, P256_RAW_LOW_S),
        ("p256 der high s", EcdsaSha256, P256_KEY, P256_DER_HIGH_S),
        ("p256 raw high s", EcdsaSha256, P256_KEY, P256_RAW_HIGH_S),
        ("rsa 2048 sha1", RsaSha1, RSA_2048_KEY, RSA_2048_SHA1),
        ("rsa 2048 sha256", RsaSha256, RSA_2048_KEY, RSA_2048_SHA256),
        (
            "rsa pkcs1 key",
            RsaSha256,
            RSA_2048_PKCS1_KEY,
            RSA_2048_SHA256,
        ),
        ("rsa 4096 sha1", RsaSha1, RSA_4096_KEY, RSA_4096_SHA1),
        ("rsa 4096 sha256", RsaSha256, RSA_4096_KEY, RSA_4096_SHA256),
    ] {
        assert_eq!(
            outcome(algorithm, key, signature, BODY)?,
            VerificationOutcome::Verified,
            "{name}"
        );
        assert_eq!(
            outcome(
                algorithm,
                key,
                signature,
                br#"{"event":"provider.test","n":2}"#
            )?,
            VerificationOutcome::Rejected(RejectionReason::SignatureMismatch),
            "{name} over another body"
        );
    }
    // A signature only counts for the digest and key it was made with.
    for (algorithm, key, signature) in [
        (RsaSha256, RSA_2048_KEY, RSA_2048_SHA1),
        (RsaSha1, RSA_2048_KEY, RSA_2048_SHA256),
        (RsaSha256, RSA_4096_KEY, RSA_2048_SHA256),
    ] {
        assert_eq!(
            outcome(algorithm, key, signature, BODY)?,
            VerificationOutcome::Rejected(RejectionReason::SignatureMismatch)
        );
    }
    Ok(())
}

#[test]
fn openssl_hmac_tags_verify_and_tampered_bodies_do_not() -> TestResult {
    use SignatureAlgorithm::{HmacSha1, HmacSha256, HmacSha384, HmacSha512};
    for (algorithm, tag) in [
        (HmacSha1, "ICCoTZOg+YkH97lVyngaJeilf0k="),
        (HmacSha256, "6hDx8yKdfjGB/jA/bejoQLbXoVKn1i3GY1ZMah8c3Os="),
        (
            HmacSha384,
            "TXUShZpha4nQ2vnXIWCo+CislGrzjEGUqjfqiamEO5lYPPzM2yNYi0SkYWs99ViZ",
        ),
        (
            HmacSha512,
            "ivN/viRHKXpNmB8HMSXur2Opf3wkeyxl4q3WfUMcKZVgE6hP/XxDfMwBDJ70LoQA9hQbtUHGcUP/amekQSm3pA==",
        ),
    ] {
        assert_eq!(
            outcome(algorithm, "openssl-vector-secret", tag, BODY)?,
            VerificationOutcome::Verified,
            "{algorithm}"
        );
        assert_eq!(
            outcome(algorithm, "openssl-vector-secret", tag, b"{}")?,
            VerificationOutcome::Rejected(RejectionReason::SignatureMismatch),
            "{algorithm} over another body"
        );
    }
    Ok(())
}

/// A PKCS#1 `RSAPublicKey` with an odd modulus of exactly `bits` bits and
/// exponent 65,537, in hexadecimal.
fn rsa_key_of(bits: usize) -> String {
    let mut modulus = vec![0_u8; bits / 8 + 1];
    modulus[1] = 0x80;
    modulus[bits / 8] = 1;
    let exponent = [0x02, 0x03, 0x01, 0x00, 0x01];
    let mut body = der(0x02, &modulus);
    body.extend(exponent);
    hex::encode(der(0x30, &body))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u16::try_from(content.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let mut encoded = vec![tag];
    match (length[0], length[1]) {
        (0, short @ ..0x80) => encoded.push(short),
        (0, long) => encoded.extend([0x81, long]),
        _ => encoded.extend([0x82, length[0], length[1]]),
    }
    encoded.extend_from_slice(content);
    encoded
}

#[test]
fn rsa_keys_are_accepted_from_2048_to_4096_bits() {
    let parsed = |bits| PublicKey::parse(SignatureAlgorithm::RsaSha256, &rsa_key_of(bits)).err();
    assert_eq!(parsed(1_024), Some(PublicKeyError::WeakRsaKey));
    assert_eq!(parsed(2_040), Some(PublicKeyError::WeakRsaKey));
    assert_eq!(parsed(2_048), None);
    assert_eq!(parsed(4_096), None);
    assert_eq!(parsed(4_104), Some(PublicKeyError::Malformed));
    assert_eq!(parsed(8_192), Some(PublicKeyError::Malformed));
}
