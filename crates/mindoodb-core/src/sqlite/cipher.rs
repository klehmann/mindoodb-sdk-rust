//! The cryptography of SQLCipher (AES-256-CBC, HMAC, PBKDF2) with the crates this program
//! has anyway, instead of OpenSSL or CommonCrypto. The files are the same.
use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use std::ffi::{c_char, c_int, c_uchar, c_void};
use std::slice::{from_raw_parts, from_raw_parts_mut};

const OK: c_int = 0;
const ERROR: c_int = 1;
type Hmacs =
    unsafe extern "C" fn(*mut c_void, c_int, *const c_uchar, c_int, *const c_uchar, c_int, *const c_uchar, c_int, *mut c_uchar) -> c_int;
type Kdf = unsafe extern "C" fn(*mut c_void, c_int, *const c_uchar, c_int, *const c_uchar, c_int, c_int, c_int, *mut c_uchar) -> c_int;
type Cipher = unsafe extern "C" fn(*mut c_void, c_int, *const c_uchar, c_int, *const c_uchar, *const c_uchar, c_int, *mut c_uchar) -> c_int;
type Name = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type Size = unsafe extern "C" fn(*mut c_void) -> c_int;
type Ctx = unsafe extern "C" fn(*mut *mut c_void) -> c_int;

/// `sqlcipher_provider` in sqlcipher.h.
#[repr(C)]
pub(super) struct Provider {
    init: Option<unsafe extern "C" fn() -> c_int>,
    shutdown: Option<unsafe extern "C" fn()>,
    provider_name: Name,
    add_random: unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int,
    random: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int,
    hmac: Hmacs,
    kdf: Kdf,
    cipher: Cipher,
    cipher_name: Name,
    key_size: Size,
    iv_size: Size,
    block_size: Size,
    hmac_size: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    ctx_init: Ctx,
    ctx_free: Ctx,
    fips_status: Size,
    provider_version: Name,
    next: *mut Provider,
}

/// Called by SQLCipher when it starts.
///
/// # Safety
/// `p` is a provider to fill in.
#[no_mangle]
pub(super) unsafe extern "C" fn mindoodb_cipher_setup(p: *mut Provider) -> c_int {
    let next = (*p).next;
    p.write(Provider {
        init: None,
        shutdown: None,
        provider_name,
        add_random,
        random,
        hmac,
        kdf,
        cipher,
        cipher_name,
        key_size,
        iv_size: block_size,
        block_size,
        hmac_size,
        ctx_init: ctx,
        ctx_free: ctx,
        fips_status: zero,
        provider_version,
        next,
    });
    OK
}
unsafe extern "C" fn provider_name(_: *mut c_void) -> *const c_char {
    c"rust".as_ptr()
}
unsafe extern "C" fn provider_version(_: *mut c_void) -> *const c_char {
    c"1".as_ptr()
}
unsafe extern "C" fn cipher_name(_: *mut c_void) -> *const c_char {
    c"aes-256-cbc".as_ptr()
}
unsafe extern "C" fn key_size(_: *mut c_void) -> c_int {
    32
}
unsafe extern "C" fn block_size(_: *mut c_void) -> c_int {
    16
}
unsafe extern "C" fn zero(_: *mut c_void) -> c_int {
    0
}
unsafe extern "C" fn ctx(_: *mut *mut c_void) -> c_int {
    OK
}
unsafe extern "C" fn add_random(_: *mut c_void, _: *const c_void, _: c_int) -> c_int {
    OK
}
unsafe extern "C" fn random(_: *mut c_void, to: *mut c_void, n: c_int) -> c_int {
    if getrandom::fill(from_raw_parts_mut(to.cast(), n as usize)).is_ok() {
        OK
    } else {
        ERROR
    }
}
/// Version 4 of the format uses only SHA-512 (2).
unsafe extern "C" fn hmac_size(_: *mut c_void, algorithm: c_int) -> c_int {
    if algorithm == 2 {
        64
    } else {
        0
    }
}
unsafe fn bytes<'a>(p: *const c_uchar, n: c_int) -> &'a [u8] {
    if p.is_null() || n <= 0 {
        &[]
    } else {
        from_raw_parts(p, n as usize)
    }
}
unsafe extern "C" fn hmac(
    _: *mut c_void,
    algorithm: c_int,
    key: *const c_uchar,
    key_n: c_int,
    a: *const c_uchar,
    a_n: c_int,
    b: *const c_uchar,
    b_n: c_int,
    to: *mut c_uchar,
) -> c_int {
    if algorithm != 2 || a.is_null() {
        return ERROR;
    }
    let Ok(mut m) = Hmac::<sha2::Sha512>::new_from_slice(bytes(key, key_n)) else { return ERROR };
    m.update(bytes(a, a_n));
    m.update(bytes(b, b_n));
    from_raw_parts_mut(to, 64).copy_from_slice(&m.finalize().into_bytes());
    OK
}
unsafe extern "C" fn kdf(
    _: *mut c_void,
    algorithm: c_int,
    pass: *const c_uchar,
    pass_n: c_int,
    salt: *const c_uchar,
    salt_n: c_int,
    rounds: c_int,
    n: c_int,
    to: *mut c_uchar,
) -> c_int {
    if algorithm != 2 || rounds < 1 || n < 1 {
        return ERROR;
    }
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(bytes(pass, pass_n), bytes(salt, salt_n), rounds as u32, from_raw_parts_mut(to, n as usize));
    OK
}
/// In and out are the same page or do not overlap.
unsafe extern "C" fn cipher(
    _: *mut c_void,
    encrypt: c_int,
    key: *const c_uchar,
    key_n: c_int,
    iv: *const c_uchar,
    from: *const c_uchar,
    n: c_int,
    to: *mut c_uchar,
) -> c_int {
    if n < 0 || n % 16 != 0 {
        return ERROR;
    }
    std::ptr::copy(from, to, n as usize);
    let (page, key, iv) = (from_raw_parts_mut(to, n as usize), bytes(key, key_n), bytes(iv, 16));
    #[cfg(target_family = "wasm")]
    if encrypt != 0 {
        let (Ok(key), Ok(iv)) = (key.try_into(), iv.try_into()) else { return ERROR };
        super::aes_table::Aes::new(key).encrypt(iv, page);
        return OK;
    }
    let done = if encrypt != 0 {
        cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv).is_ok_and(|c| c.encrypt_padded::<NoPadding>(page, n as usize).is_ok())
    } else {
        cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).is_ok_and(|c| c.decrypt_padded::<NoPadding>(page).is_ok())
    };
    if done {
        OK
    } else {
        ERROR
    }
}
