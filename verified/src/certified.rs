// Auto-extracted by `heart prove` (`heart-core::prove_bridge`) for Lean 4.35.0 (`leanrust-core-3`).
use leanrust::{ensures, input, noninterference, requires, trusted, unhackable};

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("area == 0 || area == 666 || area >= 900 -> result == false")]
#[ensures("group == 0 || group > 99 || serial == 0 || serial > 9999 -> result == false")]
#[ensures("area > 0 && area != 666 && area < 900 && group > 0 && group <= 99 && serial > 0 && serial <= 9999 -> result == true")]
#[input(area, trusted)]
#[input(group, trusted)]
#[input(serial, trusted)]
pub fn admit_veil_ssn_parts(area: u32, group: u32, serial: u32) -> bool {
    area > 0u32 && area != 666u32 && area < 900u32
        && group > 0u32 && group <= 99u32
        && serial > 0u32 && serial <= 9999u32
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("digit_count < 13 || digit_count > 19 -> result == false")]
#[ensures("first_digit == 4 && digit_count == 16 -> result == true")]
#[ensures("(first_two == 34 || first_two == 37) && digit_count == 15 -> result == true")]
#[input(first_digit, trusted)]
#[input(first_two, trusted)]
#[input(first_four, trusted)]
#[input(digit_count, trusted)]
pub fn admit_veil_card_prefix(first_digit: u32, first_two: u32, first_four: u32, digit_count: u32) -> bool {
    if digit_count < 13u32 || digit_count > 19u32 {
        false
    } else if first_digit == 4u32 && (digit_count == 13u32 || digit_count == 16u32 || digit_count == 19u32) {
        true
    } else if digit_count == 16u32 && ((first_two >= 51u32 && first_two <= 55u32) || (first_four >= 2221u32 && first_four <= 2720u32)) {
        true
    } else if digit_count == 15u32 && (first_two == 34u32 || first_two == 37u32) {
        true
    } else if (digit_count == 16u32 || digit_count == 19u32) && (first_four == 6011u32 || first_two == 65u32 || (first_four >= 6440u32 && first_four <= 6499u32)) {
        true
    } else if digit_count == 16u32 && first_four >= 3528u32 && first_four <= 3589u32 {
        true
    } else if digit_count == 14u32 && ((first_four >= 3000u32 && first_four <= 3059u32) || first_two == 36u32 || first_two == 38u32) {
        true
    } else {
        false
    }
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("lo >= hi || hi > input_len -> result == false")]
#[ensures("lo < hi && hi <= input_len -> result == true")]
#[input(lo, trusted)]
#[input(hi, trusted)]
#[input(input_len, trusted)]
pub fn admit_veil_span_bounds(lo: u64, hi: u64, input_len: u64) -> bool {
    lo < hi && hi <= input_len
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("left_hi <= right_lo || right_hi <= left_lo -> result == false")]
#[ensures("left_lo < right_hi && right_lo < left_hi -> result == true")]
#[input(left_lo, trusted)]
#[input(left_hi, trusted)]
#[input(right_lo, trusted)]
#[input(right_hi, trusted)]
pub fn veil_spans_overlap(left_lo: u64, left_hi: u64, right_lo: u64, right_hi: u64) -> bool {
    left_lo < right_hi && right_lo < left_hi
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("category != 1 && category != 2 -> result == false")]
#[ensures("category == 1 && policy_scope != 1 && policy_scope != 3 -> result == false")]
#[ensures("category == 2 && policy_scope != 2 && policy_scope != 3 -> result == false")]
#[ensures("min_conf != 0 && confidence != 1 -> result == false")]
#[input(policy_scope, trusted)]
#[input(min_conf, trusted)]
#[input(category, trusted)]
#[input(confidence, trusted)]
pub fn admit_veil_policy(policy_scope: u8, min_conf: u8, category: u8, confidence: u8) -> bool {
    let cat_ok = if category == 1u8 {
        policy_scope == 1u8 || policy_scope == 3u8
    } else if category == 2u8 {
        policy_scope == 2u8 || policy_scope == 3u8
    } else {
        false
    };
    let conf_ok = if min_conf == 0u8 { true } else { confidence == 1u8 };
    cat_ok && conf_ok
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("b == 91 || b == 93 || b == 58 || b == 64 -> result == false")]
#[ensures("(b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) -> result == true")]
#[input(b, trusted)]
pub fn admit_veil_url_user_byte(b: u8) -> bool {
    (b >= 48u8 && b <= 57u8)
        || (b >= 65u8 && b <= 90u8)
        || (b >= 97u8 && b <= 122u8)
        || b == 46u8 || b == 95u8 || b == 45u8 || b == 126u8 || b == 37u8 || b == 43u8
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("b == 91 || b == 93 || b == 0 || b == 32 -> result == false")]
#[ensures("(b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) -> result == true")]
#[input(b, trusted)]
pub fn admit_veil_auth_lead_byte(b: u8) -> bool {
    (b >= 48u8 && b <= 57u8)
        || (b >= 65u8 && b <= 90u8)
        || (b >= 97u8 && b <= 122u8)
        || b == 45u8 || b == 95u8 || b == 46u8 || b == 43u8 || b == 47u8 || b == 61u8 || b == 126u8
}

#[unhackable]
#[noninterference]
#[trusted]
#[ensures("needed > cap || needed > 1048576 -> result == false")]
#[ensures("needed <= cap && needed <= 1048576 -> result == true")]
#[input(needed, trusted)]
#[input(cap, trusted)]
pub fn admit_veil_wasm_output(needed: u64, cap: u64) -> bool {
    needed <= cap && needed <= 1048576u64
}

