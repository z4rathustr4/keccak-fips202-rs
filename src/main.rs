use keccak_fips202;

fn main() {
    let hash = keccak_fips202::sha3_256(b"Hello world!");
    println!("hash: {}", hex::encode(hash));
}
