//! The x-only Montgomery ladder on y^2 = x^3 - x + B over GF(2^160 - 47), an ECDH with
//! the controller's public key (s7commplus `real_plc/curve.py`).

use num_bigint::{BigInt, Sign};
use num_traits::{One, Zero};

const B_HEX: &[u8] = b"fdec56a0f1a148a7ca6f04463a24f5f56c3f3a4f";
const GENERATOR_X_HEX: &[u8] = b"7d2ed8e2846e58d74a7a613285471707a39d0c8e";
const SCALAR_MASK_HEX: &[u8] = b"f8e62e8673b79ca477a1d36333b1c0de6c706448";

fn constant(hex: &[u8]) -> BigInt {
    BigInt::parse_bytes(hex, 16).expect("constant")
}

fn p() -> BigInt {
    (BigInt::one() << 160u32) - 47
}

fn reduce(value: &BigInt, p: &BigInt) -> BigInt {
    let r = value % p;
    if r.sign() == Sign::Minus {
        r + p
    } else {
        r
    }
}

fn double(x: &BigInt, z: &BigInt, b: &BigInt, p: &BigInt) -> (BigInt, BigInt) {
    let xx = reduce(&(x * x), p);
    let zz = reduce(&(z * z), p);
    let s = &xx + &zz;
    (
        &s * &s - 8 * b * x * z * &zz,
        4 * z * (x * &xx - x * &zz + b * z * &zz),
    )
}

#[allow(clippy::too_many_arguments)]
fn add(
    x1: &BigInt,
    z1: &BigInt,
    x2: &BigInt,
    z2: &BigInt,
    difference: &BigInt,
    b: &BigInt,
) -> (BigInt, BigInt) {
    let cross = x1 * z2 - x2 * z1;
    let zz = z1 * z2;
    (
        2 * (x1 * z2 + x2 * z1) * (x1 * x2 - &zz) + 4 * b * &zz * &zz
            - difference * &cross * &cross,
        &cross * &cross,
    )
}

/// Affine x(scalar * Q) for the point Q with x-coordinate `x`, or 0 for infinity; both
/// as 20-byte little-endian values.
pub fn x_multiply(scalar: &[u8; 20], x: &[u8; 20]) -> [u8; 20] {
    let p = p();
    let b = constant(B_HEX);
    let scalar = BigInt::from_bytes_le(Sign::Plus, scalar);
    let x = reduce(&BigInt::from_bytes_le(Sign::Plus, x), &p);
    let mut low = (BigInt::one(), BigInt::zero());
    let mut high = (x.clone(), BigInt::one());
    for bit in (0..scalar.bits()).rev() {
        let total = add(&low.0, &low.1, &high.0, &high.1, &x, &b);
        if scalar.bit(bit) {
            low = total;
            high = double(&high.0, &high.1, &b, &p);
        } else {
            high = total;
            low = double(&low.0, &low.1, &b, &p);
        }
        low = (reduce(&low.0, &p), reduce(&low.1, &p));
        high = (reduce(&high.0, &p), reduce(&high.1, &p));
    }
    let result = if low.1.is_zero() {
        BigInt::zero()
    } else {
        let inverse = low.1.modpow(&(&p - 2), &p);
        reduce(&(&low.0 * inverse), &p)
    };
    to_bytes20(&result)
}

fn to_bytes20(value: &BigInt) -> [u8; 20] {
    let (_, bytes) = value.to_bytes_le();
    let mut out = [0u8; 20];
    out[..bytes.len()].copy_from_slice(&bytes);
    out
}

/// The generator's x-coordinate.
pub fn generator_x() -> [u8; 20] {
    to_bytes20(&constant(GENERATOR_X_HEX))
}

/// The scalar the ladder walks for a 20-byte `prng2`.
pub fn ladder_scalar(prng2: &[u8]) -> [u8; 20] {
    let mask = to_bytes20(&constant(SCALAR_MASK_HEX));
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = prng2[i] ^ mask[i];
    }
    out
}
