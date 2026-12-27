//! Says what is missing before a linker says it in its own words.
fn main() {
    println!("cargo::rerun-if-env-changed=LIBSQLITE3_FLAGS");
    println!("cargo::rerun-if-changed=build.rs");
    if !std::env::var("LIBSQLITE3_FLAGS").is_ok_and(|f| f.contains("SQLCIPHER_CRYPTO_CUSTOM=mindoodb_cipher_setup")) {
        println!(
            "cargo::error=MindooDB needs this in the file .cargo/config.toml next to your Cargo.toml, for SQLCipher takes its cryptography \
             from there:   [env]   LIBSQLITE3_FLAGS = \"-DSQLCIPHER_CRYPTO_CUSTOM=mindoodb_cipher_setup\""
        );
    }
}
