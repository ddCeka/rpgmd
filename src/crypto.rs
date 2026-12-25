pub fn xor_decrypt_stream(data: &mut [u8], mut key: u32) -> u32 {
    for chunk in data.chunks_mut(4) {
        let key_bytes = key.to_le_bytes();
        for (b, k) in chunk.iter_mut().zip(key_bytes.iter()) {
            *b ^= *k;
        }
        if chunk.len() == 4 {
            key = key.wrapping_mul(7).wrapping_add(3);
        }
    }
    key
}

pub fn derive_vxace_key_from_seed(seed: u32) -> u32 {
    seed.wrapping_mul(9).wrapping_add(3)
}
