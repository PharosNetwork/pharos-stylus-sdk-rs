//! Provides functions for transient storage operations.
//!
//! This module offers functionality to store and load data in transient storage,
//! utilizing the `hostio` crate for low-level operations. The transient storage
//! allows temporary storage of data that persists across specific execution contexts.
use crate::hostio;
use alloy_primitives::{B256, U256};

/// Stores a value in transient storage.
///
/// This function takes a key and a value, both as 256-bit values (`B256`), and
/// stores the value in transient storage using the provided key. The storage
/// operation is performed via the `hostio::transientStore` function, which
/// expects raw pointers to the key and value data.
///
/// # Safety
/// This function uses `unsafe` code to call the `hostio::transientStore` function.
/// It assumes that the `hostio` crate is correctly implemented and that the
/// transient storage mechanism is properly configured.
///
/// # Arguments
/// * `key` - A 256-bit key (`B256`) used to identify the stored value.
/// * `value` - A 256-bit value (`B256`) to be stored in transient storage.
pub fn tstore(key: B256, value: B256) {
    unsafe { hostio::transientStore(key.as_slice().as_ptr(), value.as_slice().as_ptr()) };
}

/// Loads a value from transient storage.
///
/// This function takes a key as a 256-bit value (`B256`) and retrieves the
/// corresponding value from transient storage. The loaded value is returned
/// as a `B256` object. The storage operation is performed via the
/// `hostio::transientLoad` function, which expects raw pointers to the key
/// and a buffer to store the loaded value.
///
/// # Safety
/// This function uses `unsafe` code to call the `hostio::transientLoad` function.
/// It assumes that the `hostio` crate is correctly implemented and that the
/// transient storage mechanism is properly configured.
///
/// # Arguments
/// * `key` - A 256-bit key (`B256`) used to identify the value to be loaded.
///
/// # Returns
/// * `B256` - The loaded value from transient storage.
pub fn tload(key: B256) -> B256 {
    let mut buf = [0u8; 32];
    unsafe { hostio::transientLoad(key.as_slice().as_ptr(), buf.as_mut_ptr()) };
    B256::from(U256::from_be_bytes(buf))
}
