pub type KeccakLane = u64;
const LANES: usize = 25;
const NUM_ROUNDS: usize = 24;
const STATE_BYTES: usize = 200;

#[inline]
fn rol64(a: u64, offset: u32) -> u64 {
    a.rotate_left(offset)
}

fn lfsr86540(lfsr: &mut u8) -> bool {
    let result = (*lfsr & 0x01) != 0;
    if (*lfsr & 0x80) != 0 {
        *lfsr = (*lfsr << 1) ^ 0x71;
    } else {
        *lfsr <<= 1;
    }
    result
}

#[inline]
fn idx(x: usize, y: usize) -> usize {
    x + 5 * y
}

pub fn keccak_f1600_permute_u64(state: &mut [KeccakLane; LANES]) {
    let mut lfsr: u8 = 0x01;
    for _ in 0..NUM_ROUNDS {
        // θ step
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = (0..5).map(|y| state[idx(x, y)]).fold(0, |a, b| a ^ b);
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
            for y in 0..5 {
                state[idx(x, y)] ^= d;
            }
        }

        // ρ and π steps combined
        let mut x = 1;
        let mut y = 0;
        let mut current = state[idx(x, y)];
        for t in 0..NUM_ROUNDS {
            let r = ((t + 1) * (t + 2) / 2 % 64) as u32;
            let new_x = y;
            let new_y = (2 * x + 3 * y) % 5;
            let temp = state[idx(new_x, new_y)];
            state[idx(new_x, new_y)] = rol64(current, r);
            current = temp;
            x = new_x;
            y = new_y;
        }

        // χ step
        for y in 0..5 {
            let mut temp = [0u64; 5];
            for x in 0..5 {
                temp[x] = state[idx(x, y)];
            }
            for x in 0..5 {
                state[idx(x, y)] = temp[x] ^ ((!temp[(x + 1) % 5]) & temp[(x + 2) % 5]);
            }
        }

        // ι step
        for j in 0..7 {
            if lfsr86540(&mut lfsr) {
                state[0] ^= 1u64 << ((1 << j) - 1);
            }
        }
    }
}

pub fn sha3_256(input: &[u8]) -> Vec<u8> {
    const RATE: usize = 136;
    const OUTPUT_LEN: usize = 32;
    let mut state = [0u8; STATE_BYTES];
    let mut out = Vec::with_capacity(OUTPUT_LEN);
    let mut offset = 0;

    while offset < input.len() {
        let block = std::cmp::min(RATE, input.len() - offset);
        for i in 0..block {
            state[i] ^= input[offset + i];
        }
        offset += block;
        if block == RATE {
            let state_words: &mut [u64; 25] = unsafe {
                &mut *(state.as_mut_ptr() as *mut [u64; 25])
            };
            keccak_f1600_permute_u64(state_words);
        }
    }

    // padding
    state[offset] ^= 0x06;
    state[RATE - 1] ^= 0x80;
    let state_words: &mut [u64; 25] = unsafe {
        &mut *(state.as_mut_ptr() as *mut [u64; 25])
    };
    keccak_f1600_permute_u64(state_words);

    while out.len() < OUTPUT_LEN {
        let chunk = std::cmp::min(RATE, OUTPUT_LEN - out.len());
        out.extend_from_slice(&state[..chunk]);
        if out.len() < OUTPUT_LEN {
            let state_words: &mut [u64; 25] = unsafe {
                &mut *(state.as_mut_ptr() as *mut [u64; 25])
            };
            keccak_f1600_permute_u64(state_words);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha3_256() {
        let hash = sha3_256(b"");
        let expected = hex::decode("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a").unwrap();
        assert_eq!(hash, expected);
    }
}

