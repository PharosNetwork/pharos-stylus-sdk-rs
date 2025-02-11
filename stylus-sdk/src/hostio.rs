// Copyright 2022-2024, Offchain Labs, Inc.
// For licensing, see https://github.com/OffchainLabs/stylus-sdk-rs/blob/main/licenses/COPYRIGHT.md

//! Raw host I/Os for low-level access to the Stylus runtime.
//!
//! This module is only available when the `hostio` feature flag is enabled, which exposes
//! low-level functions for accessing the VM directly. Most users should instead use the
//! high-level equivalents of [`block`](crate::block), [`contract`](crate::contract),
//! [`crypto`](crate::crypto), [`evm`](crate::evm), [`msg`](crate::msg), and [`tx`](crate::tx).
//!
#![cfg_attr(
    feature = "hostio",
    doc = r##"
```no_run
use stylus_sdk::hostio;
use stylus_sdk::{alloy_primitives::Address, msg};

let mut sender = Address::ZERO;
unsafe {
    hostio::msg_sender(sender.as_mut_ptr());
}

assert_eq!(sender, msg::sender());
```
"##
)]

use alloy_primitives::U256;
use cfg_if::cfg_if;

/// wrapper funcs to wrap hostapis
/// Gets the ETH balance in wei of the account at the given address.
/// The semantics are equivalent to that of the EVM's [`BALANCE`] opcode.
///
/// [`BALANCE`]: https://www.evm.codes/#31
/// # Safety
pub unsafe fn account_balance(address: *const u8, dest: *mut u8) {
    // account_balance is u256 big endian bytes
    getExternalBalance(address, dest);
}

/// Gets the address of the account that called the program. For normal L2-to-L2 transactions
/// the semantics are equivalent to that of the EVM's [`CALLER`] opcode, including in cases
/// arising from [`DELEGATE_CALL`].
///
/// For L1-to-L2 retryable ticket transactions, the top-level sender's address will be aliased.
/// See [`Retryable Ticket Address Aliasing`] for more information on how this works.
///
/// [`CALLER`]: https://www.evm.codes/#33
/// [`DELEGATE_CALL`]: https://www.evm.codes/#f4
/// [`Retryable Ticket Address Aliasing`]: https://developer.arbitrum.io/arbos/l1-to-l2-messaging#address-aliasing
/// # Safety
pub unsafe fn msg_sender(sender: *mut u8) {
    getCaller(sender)
}

/// Whether the current call is reentrant.
/// # Safety
pub unsafe fn msg_reentrant() -> bool {
    false
}

/// Writes the final return data. If not called before the program exists, the return data will
/// be 0 bytes long. Note that this hostio does not cause the program to exit, which happens
/// naturally when `user_entrypoint` returns.
/// # Safety
pub unsafe fn write_result(data: *const u8, len: usize) {
    finish(data, len as i32)
}

/// Get the ETH value in wei sent to the program. The semantics are equivalent to that of the
/// EVM's [`CALLVALUE`] opcode.
///
/// [`CALLVALUE`]: https://www.evm.codes/#34
/// # Safety
pub unsafe fn msg_value(u256_be_bytes_value: *mut u8) {
    // value is u256 big endian bytes(32 bytes)
    getCallValue(u256_be_bytes_value)
}

/// Reads the program calldata. The semantics are equivalent to that of the EVM's
/// [`CALLDATA_COPY`] opcode when requesting the entirety of the current call's calldata.
///
/// [`CALLDATA_COPY`]: https://www.evm.codes/#37
/// # Safety
pub unsafe fn read_args(dest: *mut u8, len: usize) {
    callDataCopy(dest, 0, len as i32)
}

/// Emits an EVM log with the given number of topics and data, the first bytes of which should
/// be the 32-byte-aligned topic data. The semantics are equivalent to that of the EVM's
/// [`LOG0`], [`LOG1`], [`LOG2`], [`LOG3`], and [`LOG4`] opcodes based on the number of topics
/// specified. Requesting more than `4` topics will induce a revert.
///
/// [`LOG0`]: https://www.evm.codes/#a0
/// [`LOG1`]: https://www.evm.codes/#a1
/// [`LOG2`]: https://www.evm.codes/#a2
/// [`LOG3`]: https://www.evm.codes/#a3
/// [`LOG4`]: https://www.evm.codes/#a4
/// # Safety
pub unsafe fn emit_log(data: *const u8, len: usize, topics: usize) {
    let mut topic1: *const u8 = core::ptr::null();
    let mut topic2: *const u8 = core::ptr::null();
    let mut topic3: *const u8 = core::ptr::null();
    let mut topic4: *const u8 = core::ptr::null();
    let mut remaining: *const u8 = data;
    if topics >= 1 {
        topic1 = remaining;
        remaining = remaining.add(32); // each topic has 32 bytes
    }
    if topics >= 2 {
        topic2 = remaining;
        remaining = remaining.add(32);
    }
    if topics >= 3 {
        topic3 = remaining;
        remaining = remaining.add(32);
    }
    if topics >= 4 {
        topic4 = remaining;
        remaining = remaining.add(32);
    }
    let last_data = remaining;
    emitLogEvent(
        last_data,
        (len - 32 * topics) as i32,
        topics as i32,
        topic1,
        topic2,
        topic3,
        topic4,
    )
}

/// Reads a 32-byte value from permanent storage. Stylus's storage format is identical to
/// that of the EVM. This means that, under the hood, this hostio is accessing the 32-byte
/// value stored in the EVM state trie at offset `key`, which will be `0` when not previously
/// set. The semantics, then, are equivalent to that of the EVM's [`SLOAD`] opcode.
///
/// Note: the Stylus VM implements storage caching. This means that repeated calls to the same key
/// will cost less than in the EVM.
///
/// [`SLOAD`]: https://www.evm.codes/#54
/// # Safety
pub unsafe fn storage_load_bytes32(key: *const u8, dest: *mut u8) {
    storageLoad(key, dest);
}

/// Writes a 32-byte value to the permanent storage cache. Stylus's storage format is identical to that
/// of the EVM. This means that, under the hood, this hostio represents storing a 32-byte value into
/// the EVM state trie at offset `key`. Refunds are tabulated exactly as in the EVM. The semantics, then,
/// are equivalent to that of the EVM's [`SSTORE`] opcode.
///
/// Note: because the value is cached, one must call `storage_flush_cache` to persist it.
///
/// [`SSTORE`]: https://www.evm.codes/#55
/// # Safety
pub unsafe fn storage_cache_bytes32(key: *const u8, value: *const u8) {
    storageStore(key, value)
}

/// Efficiently computes the [`keccak256`] hash of the given preimage.
/// The semantics are equivalent to that of the EVM's [`SHA3`] opcode.
///
/// [`keccak256`]: https://en.wikipedia.org/wiki/SHA-3
/// [`SHA3`]: https://www.evm.codes/#20
/// # Safety
pub unsafe fn native_keccak256(bytes: *const u8, len: usize, output: *mut u8) {
    keccak256(bytes, len as i32, output)
}

/// Persists any dirty values in the storage cache to the EVM state trie, dropping the cache entirely if requested.
/// Analogous to repeated invocations of [`SSTORE`].
///
/// [`SSTORE`]: https://www.evm.codes/#55
/// # Safety
pub unsafe fn storage_flush_cache(_clear: bool) {
    // Nothing to do here
}

/// Gets the size of the code in bytes at the given address. The semantics are equivalent
/// to that of the EVM's [`EXT_CODESIZE`].
///
/// [`EXT_CODESIZE`]: https://www.evm.codes/#3B
/// # Safety
pub unsafe fn account_code_size(address: *const u8) -> usize {
    getExternalCodeSize(address) as usize
}

/// Gets a subset of the code from the account at the given address. The semantics are identical to that
/// of the EVM's [`EXT_CODE_COPY`] opcode, aside from one small detail: the write to the buffer `dest` will
/// stop after the last byte is written. This is unlike the EVM, which right pads with zeros in this scenario.
/// The return value is the number of bytes written, which allows the caller to detect if this has occurred.
///
/// [`EXT_CODE_COPY`]: https://www.evm.codes/#3C
/// # Safety
pub unsafe fn account_code(address: *const u8, offset: usize, size: usize, dest: *mut u8) {
    externalCodeCopy(address, dest, offset as u32, size as u32)
}

// end wrapper funcs of hostapis

macro_rules! vm_hooks {
    (
        $(#[$block_meta:meta])*             // macros & docstrings to apply to all funcs
        module($link:literal, $stub:ident); // configures the wasm_import_module to link

        // all the function declarations
        $($(#[$meta:meta])* $vis:vis fn $func:ident ($($arg:ident : $arg_type:ty),* ) $(-> $return_type:ty)?);*
    ) => {
        cfg_if! {
            if #[cfg(feature = "export-abi")] {
                // Generate a stub for each function.
                // We use a module for the block macros & docstrings.
                $(#[$block_meta])*
                mod $stub {
                    $(
                        $(#[$meta])*
                        #[allow(unused_variables, clippy::missing_safety_doc)]
                        $vis unsafe fn $func($($arg : $arg_type),*) $(-> $return_type)? {
                            unimplemented!()
                        }
                    )*
                }
                pub use $stub::*;
            } else {
                // Generate a wasm import for each function.
                $(#[$block_meta])*
                #[link(wasm_import_module = $link)]
                extern "C" {
                    $(
                        $(#[$meta])*
                        $vis fn $func($($arg : $arg_type),*) $(-> $return_type)?;
                    )*
                }
            }
        }
    };
}

/// Gets the code hash of the account at the given address. The semantics are equivalent
/// to that of the EVM's [`EXT_CODEHASH`] opcode. Note that the code hash of an account without
/// code will be the empty hash
/// `keccak("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
///
/// [`EXT_CODEHASH`]: https://www.evm.codes/#3F
/// # Safety
pub unsafe fn account_codehash(address: *const u8, dest: *mut u8) {
    getExternalCodeHash(address, dest)
}

/// Gets the basefee of the current block. The semantics are equivalent to that of the EVM's
/// [`BASEFEE`] opcode.
///
/// [`BASEFEE`]: https://www.evm.codes/#48
/// # Safety
pub unsafe fn block_basefee(basefee: *mut u8) {
    getBaseFee(basefee)
}

/// Gets the unique chain identifier of the Arbitrum chain. The semantics are equivalent to
/// that of the EVM's [`CHAIN_ID`] opcode.
///
/// [`CHAIN_ID`]: https://www.evm.codes/#46
/// # Safety
pub unsafe fn chainid() -> u64 {
    unsafe {
        let mut id = [0u8; 32];
        getChainId(id.as_mut_ptr());
        let u256_id = U256::from_be_bytes(id);
        as_u64_saturated!(u256_id)
    }
}

/// Gets the coinbase of the current block, which on Arbitrum chains is the L1 batch poster's
/// address. This differs from Ethereum where the validator including the transaction
/// determines the coinbase.
/// # Safety
pub unsafe fn block_coinbase(coinbase: *mut u8) {
    getBlockCoinbase(coinbase)
}

/// Gets the gas limit of the current block. The semantics are equivalent to that of the EVM's
/// [`GAS_LIMIT`] opcode. Note that as of the time of this writing, `evm.codes` incorrectly
/// implies that the opcode returns the gas limit of the current transaction.  When in doubt,
/// consult [`The Ethereum Yellow Paper`].
///
/// [`GAS_LIMIT`]: https://www.evm.codes/#45
/// [`The Ethereum Yellow Paper`]: https://ethereum.github.io/yellowpaper/paper.pdf
/// # Safety
pub unsafe fn block_gas_limit() -> u64 {
    unsafe { getBlockGasLimit() }
}

/// Gets a bounded estimate of the L1 block number at which the Sequencer sequenced the
/// transaction. See [`Block Numbers and Time`] for more information on how this value is
/// determined.
///
/// [`Block Numbers and Time`]: https://developer.arbitrum.io/time
/// # Safety
pub unsafe fn block_number() -> u64 {
    unsafe { getBlockNumber() }
}

/// Gets a bounded estimate of the Unix timestamp at which the Sequencer sequenced the
/// transaction. See [`Block Numbers and Time`] for more information on how this value is
/// determined.
///
/// [`Block Numbers and Time`]: https://developer.arbitrum.io/time
/// # Safety
pub unsafe fn block_timestamp() -> u64 {
    unsafe { getBlockTimestamp() }
}

/// Calls the contract at the given address with options for passing value and to limit the
/// amount of gas supplied. The return status indicates whether the call succeeded, and is
/// nonzero on failure.
///
/// In both cases `return_data_len` will store the length of the result, the bytes of which can
/// be read via the `read_return_data` hostio. The bytes are not returned directly so that the
/// programmer can potentially save gas by choosing which subset of the return result they'd
/// like to copy.
///
/// The semantics are equivalent to that of the EVM's [`CALL`] opcode, including callvalue
/// stipends and the 63/64 gas rule. This means that supplying the `u64::MAX` gas can be used
/// to send as much as possible.
///
/// [`CALL`]: https://www.evm.codes/#f1
/// # Safety
pub unsafe fn call_contract(
    contract: *const u8,
    calldata: *const u8,
    calldata_len: usize,
    value: *const u8,
    gas: u64,
    return_data_len: *mut usize,
) -> u8 {
    let result = callContract(gas, contract, value, calldata, calldata_len as u32);
    if result == 0 {
        let return_len = getReturnDataSize();
        *return_data_len = return_len as usize;
    }
    result as u8
}

/// Delegate calls the contract at the given address, with the option to limit the amount of
/// gas supplied. The return status indicates whether the call succeeded, and is nonzero on
/// failure.
///
/// In both cases `return_data_len` will store the length of the result, the bytes of which
/// can be read via the `read_return_data` hostio. The bytes are not returned directly so that
/// the programmer can potentially save gas by choosing which subset of the return result
/// they'd like to copy.
///
/// The semantics are equivalent to that of the EVM's [`DELEGATE_CALL`] opcode, including the
/// 63/64 gas rule. This means that supplying `u64::MAX` gas can be used to send as much as
/// possible.
///
/// [`DELEGATE_CALL`]: https://www.evm.codes/#F4
/// # Safety
pub unsafe fn delegate_call_contract(
    contract: *const u8,
    calldata: *const u8,
    calldata_len: usize,
    gas: u64,
    return_data_len: *mut usize,
) -> u8 {
    let result = callDelegate(gas, contract, calldata, calldata_len as u32);
    if result == 0 {
        let return_len = getReturnDataSize();
        *return_data_len = return_len as usize;
    }
    result as u8
}

/// Static calls the contract at the given address, with the option to limit the amount of gas
/// supplied. The return status indicates whether the call succeeded, and is nonzero on
/// failure.
///
/// In both cases `return_data_len` will store the length of the result, the bytes of which can
/// be read via the `read_return_data` hostio. The bytes are not returned directly so that the
/// programmer can potentially save gas by choosing which subset of the return result they'd
/// like to copy.
///
/// The semantics are equivalent to that of the EVM's [`STATIC_CALL`] opcode, including the
/// 63/64 gas rule. This means that supplying `u64::MAX` gas can be used to send as much as
/// possible.
///
/// [`STATIC_CALL`]: https://www.evm.codes/#FA
/// # Safety
pub unsafe fn static_call_contract(
    contract: *const u8,
    calldata: *const u8,
    calldata_len: usize,
    gas: u64,
    return_data_len: *mut usize,
) -> u8 {
    let result = callStatic(gas, contract, calldata, calldata_len as u32);
    if result == 0 {
        let return_len = getReturnDataSize();
        *return_data_len = return_len as usize;
    }
    result as u8
}

/// Gets the address of the current program. The semantics are equivalent to that of the EVM's
/// [`ADDRESS`] opcode.
///
/// [`ADDRESS`]: https://www.evm.codes/#30
/// # Safety
pub unsafe fn contract_address(address: *mut u8) {
    getAddress(address)
}

/// Gets the amount of gas left after paying for the cost of this hostio. The semantics are
/// equivalent to that of the EVM's [`GAS`] opcode.
///
/// [`GAS`]: https://www.evm.codes/#5a
/// # Safety
pub unsafe fn evm_gas_left() -> u64 {
    unsafe { getGasLeft() }
}

/// Deploys a new contract using the init code provided, which the EVM executes to construct
/// the code of the newly deployed contract. The init code must be written in EVM bytecode, but
/// the code it deploys can be that of a Stylus program. The code returned will be treated as
/// WASM if it begins with the EOF-inspired header `0xEFF000`. Otherwise the code will be
/// interpreted as that of a traditional EVM-style contract. See [`Deploying Stylus Programs`]
/// for more information on writing init code.
///
/// On success, this hostio returns the address of the newly created account whose address is
/// a function of the sender and nonce. On failure the address will be `0`, `return_data_len`
/// will store the length of the revert data, the bytes of which can be read via the
/// `read_return_data` hostio. The semantics are equivalent to that of the EVM's [`CREATE`]
/// opcode, which notably includes the exact address returned.
///
/// [`Deploying Stylus Programs`]: https://docs.arbitrum.io/stylus/stylus-quickstart
/// [`CREATE`]: https://www.evm.codes/#f0
/// # Safety
pub unsafe fn create1(
    value: *const u8,
    code: *const u8,
    code_len: usize,
    data: *const u8,
    data_len: usize,
    contract: *mut u8,
    revert_data_len: *mut usize,
) {
    let zero_u256 = [0u8; 32];
    let result = createContract(
        value,
        code,
        code_len as u32,
        data,
        data_len as u32,
        zero_u256.as_ptr(),
        0,
        contract,
    );
    if result != 0 {
        let return_len = getReturnDataSize();
        *revert_data_len = return_len as usize;
    }
}

/// Deploys a new contract using the init code provided, which the EVM executes to construct
/// the code of the newly deployed contract. The init code must be written in EVM bytecode, but
/// the code it deploys can be that of a Stylus program. The code returned will be treated as
/// WASM if it begins with the EOF-inspired header `0xEFF000`. Otherwise the code will be
/// interpreted as that of a traditional EVM-style contract. See [`Deploying Stylus Programs`]
/// for more information on writing init code.
///
/// On success, this hostio returns the address of the newly created account whose address is a
/// function of the sender, salt, and init code. On failure the address will be `0`,
/// `return_data_len` will store the length of the revert data, the bytes of which can be read
/// via the `read_return_data` hostio. The semantics are equivalent to that of the EVM's
/// `[CREATE2`] opcode, which notably includes the exact address returned.
///
/// [`Deploying Stylus Programs`]: https://docs.arbitrum.io/stylus/stylus-quickstart
/// [`CREATE2`]: https://www.evm.codes/#f5
/// # Safety
#[allow(clippy::too_many_arguments)]
pub unsafe fn create2(
    value: *const u8,
    code: *const u8,
    code_len: usize,
    data: *const u8,
    data_len: usize,
    salt: *const u8,
    contract: *mut u8,
    revert_data_len: *mut usize,
) {
    let result = createContract(
        value,
        code,
        code_len as u32,
        data,
        data_len as u32,
        salt,
        1,
        contract,
    );
    if result != 0 {
        let return_len = getReturnDataSize();
        *revert_data_len = return_len as usize;
    }
}

/// Copies the bytes of the last EVM call or deployment return result. Does not revert if out of
/// bounds, but rather copies the overlapping portion. The semantics are otherwise equivalent
/// to that of the EVM's [`RETURN_DATA_COPY`] opcode.
///
/// Returns the number of bytes written.
///
/// [`RETURN_DATA_COPY`]: https://www.evm.codes/#3e
/// # Safety
pub unsafe fn read_return_data(dest: *mut u8, offset: usize, size: usize) -> usize {
    returnDataCopy(dest, offset as u32, size as u32);
    size
}

/// Returns the length of the last EVM call or deployment return result, or `0` if neither have
/// happened during the program's execution. The semantics are equivalent to that of the EVM's
/// [`RETURN_DATA_SIZE`] opcode.
///
/// [`RETURN_DATA_SIZE`]: https://www.evm.codes/#3d
/// # Safety
pub unsafe fn return_data_size() -> usize {
    getReturnDataSize() as usize
}

/// Gets the gas price in wei per gas, which on Arbitrum chains equals the basefee. The
/// semantics are equivalent to that of the EVM's [`GAS_PRICE`] opcode.
///
/// [`GAS_PRICE`]: https://www.evm.codes/#3A
/// # Safety
pub unsafe fn tx_gas_price(gas_price: *mut u8) {
    // input gas_price is u256*, but hostapi receive u128*
    getTxGasPrice(gas_price.add(16))
}

/// Gets the top-level sender of the transaction. The semantics are equivalent to that of the
/// EVM's [`ORIGIN`] opcode.
///
/// [`ORIGIN`]: https://www.evm.codes/#32
/// # Safety
pub unsafe fn tx_origin(origin: *mut u8) {
    getTxOrigin(origin)
}

vm_hooks! {
    module("env", env);

    /// Gets the address of the account that called the program.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the address will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (20 bytes for an Ethereum address).
    #[allow(non_snake_case)]
    pub fn getAddress(result: *mut u8);

    /// Gets the block hash for a given block number.
    ///
    /// # Parameters
    /// * `number` - The block number for which to retrieve the hash.
    /// * `result` - A pointer to a buffer where the block hash will be stored.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (32 bytes for a block hash).
    #[allow(non_snake_case)]
    pub fn getBlockHash(number: u64, result: *mut u8) -> i32;

    /// Gets the block coinbase address.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the coinbase address will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (20 bytes for an Ethereum address).
    #[allow(non_snake_case)]
    pub fn getBlockCoinbase(result: *mut u8);

    /// Gets the block prevrandao value.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the prevrandao value will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (32 bytes for a prevrandao value).
    #[allow(non_snake_case)]
    pub fn getBlockPrevRandao(result: *mut u8);

    /// Gets the block gas limit.
    ///
    /// # Returns
    /// * `u64` - The block gas limit.
    #[allow(non_snake_case)]
    pub fn getBlockGasLimit() -> u64;

    /// Gets the block timestamp.
    ///
    /// # Returns
    /// * `u64` - The block timestamp.
    #[allow(non_snake_case)]
    pub fn getBlockTimestamp() -> u64;

    /// Gets the remaining gas for the current execution context.
    ///
    /// # Returns
    /// * `u64` - The remaining gas.
    #[allow(non_snake_case)]
    pub fn getGasLeft() -> u64;

    /// Gets the current block number.
    ///
    /// # Returns
    /// * `u64` - The current block number.
    #[allow(non_snake_case)]
    pub fn getBlockNumber() -> u64;

    /// Gets the transaction gas price.
    ///
    /// # Parameters
    /// * `value` - A pointer to a buffer where the gas price will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `value` pointer
    /// is valid and points to a buffer of sufficient size (32 bytes for a gas price).
    #[allow(non_snake_case)]
    pub fn getTxGasPrice(value: *mut u8);

    /// Gets the transaction origin address.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the origin address will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (20 bytes for an Ethereum address).
    #[allow(non_snake_case)]
    pub fn getTxOrigin(result: *mut u8);

    /// Gets the base fee for the current block.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the base fee will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (32 bytes for a base fee).
    #[allow(non_snake_case)]
    pub fn getBaseFee(result: *mut u8);

    /// Gets the blob base fee for the current block.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the blob base fee will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (32 bytes for a blob base fee).
    #[allow(non_snake_case)]
    pub fn getBlobBaseFee(result: *mut u8);

    /// Gets the chain ID.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the chain ID will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size (16 bytes for a chain ID).
    #[allow(non_snake_case)]
    pub fn getChainId(result: *mut u8);

    /// Gets the external code hash for a given address.
    ///
    /// # Parameters
    /// * `address` - A pointer to the address for which to retrieve the code hash.
    /// * `result` - A pointer to a buffer where the code hash will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address` and `result`
    /// pointers are valid and point to buffers of sufficient size (20 bytes for an address
    /// and 32 bytes for a code hash).
    #[allow(non_snake_case)]
    pub fn getExternalCodeHash(address: *const u8, result: *mut u8);

    /// Stores a key-value pair in transient storage.
    ///
    /// # Parameters
    /// * `key` - A pointer to the key to store.
    /// * `value` - A pointer to the value to store.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `key` and `value`
    /// pointers are valid and point to buffers of sufficient size (32 bytes for each).
    #[allow(non_snake_case)]
    pub fn transientStore(key: *const u8, value: *const u8);

    /// Loads a value from transient storage by key.
    ///
    /// # Parameters
    /// * `key` - A pointer to the key for which to retrieve the value.
    /// * `result` - A pointer to a buffer where the loaded value will be stored.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `key` and `result`
    /// pointers are valid and point to buffers of sufficient size (32 bytes for each).
    #[allow(non_snake_case)]
    pub fn transientLoad(key: *const u8, result: *mut u8);

    /// Copies the contract code into a buffer.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the code will be stored.
    /// * `code_offset` - The offset within the contract code to start copying from.
    /// * `length` - The number of bytes to copy.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size.
    #[allow(non_snake_case)]
    pub fn codeCopy(result: *mut u8, code_offset: u32, length: u32);

    /// Gets the size of the contract code.
    ///
    /// # Returns
    /// * `u32` - The size of the contract code.
    #[allow(non_snake_case)]
    pub fn getCodeSize() -> u32;

    /// Copies the external contract code into a buffer.
    ///
    /// # Parameters
    /// * `address` - A pointer to the address of the external contract.
    /// * `result` - A pointer to a buffer where the code will be stored.
    /// * `code_offset` - The offset within the contract code to start copying from.
    /// * `length` - The number of bytes to copy.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address`, `result`
    /// pointers are valid and point to buffers of sufficient size (20 bytes for an address).
    #[allow(non_snake_case)]
    pub fn externalCodeCopy(address: *const u8, result: *mut u8, code_offset: u32, length: u32);

    /// Gets the size of the external contract code.
    ///
    /// # Parameters
    /// * `address` - A pointer to the address of the external contract.
    ///
    /// # Returns
    /// * `u32` - The size of the external contract code.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address` pointer
    /// is valid and points to a buffer of sufficient size (20 bytes for an address).
    #[allow(non_snake_case)]
    pub fn getExternalCodeSize(address: *const u8) -> u32;

    /// Calls a contract at a given address.
    ///
    /// # Parameters
    /// * `gas` - The amount of gas to allocate for the call.
    /// * `address` - A pointer to the address of the contract to call.
    /// * `value` - A pointer to the value to send with the call.
    /// * `data` - A pointer to the call data.
    /// * `data_length` - The length of the call data.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address`, `value`,
    /// and `data` pointers are valid and point to buffers of sufficient size.
    #[allow(non_snake_case)]
    pub fn callContract(gas: u64, address: *const u8, value: *const u8, data: *const u8, data_length: u32) -> i32;

    /// Calls code at a given address.
    ///
    /// # Parameters
    /// * `gas` - The amount of gas to allocate for the call.
    /// * `address` - A pointer to the address of the code to call.
    /// * `value` - A pointer to the value to send with the call.
    /// * `data` - A pointer to the call data.
    /// * `data_length` - The length of the call data.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address`, `value`,
    /// and `data` pointers are valid and point to buffers of sufficient size.
    #[allow(non_snake_case)]
    pub fn callCode(gas: u64, address: *const u8, value: *const u8, data: *const u8, data_length: u32) -> i32;

    /// Performs a delegate call to a contract at a given address.
    ///
    /// # Parameters
    /// * `gas` - The amount of gas to allocate for the call.
    /// * `address` - A pointer to the address of the contract to call.
    /// * `data` - A pointer to the call data.
    /// * `data_length` - The length of the call data.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address` and `data`
    /// pointers are valid and point to buffers of sufficient size.
    #[allow(non_snake_case)]
    pub fn callDelegate(gas: u64, address: *const u8, data: *const u8, data_length: u32) -> i32;

    /// Performs a static call to a contract at a given address.
    ///
    /// # Parameters
    /// * `gas` - The amount of gas to allocate for the call.
    /// * `address` - A pointer to the address of the contract to call.
    /// * `data` - A pointer to the call data.
    /// * `data_length` - The length of the call data.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address` and `data`
    /// pointers are valid and point to buffers of sufficient size.
    #[allow(non_snake_case)]
    pub fn callStatic(gas: u64, address: *const u8, data: *const u8, data_length: u32) -> i32;

    /// Creates a new contract.
    ///
    /// # Parameters
    /// * `value` - A pointer to the value to send with the creation.
    /// * `code` - A pointer to the contract code.
    /// * `code_length` - The length of the contract code.
    /// * `data` - A pointer to the creation data.
    /// * `data_length` - The length of the creation data.
    /// * `salt` - A pointer to the salt for CREATE2.
    /// * `is_create2` - A flag indicating whether to use CREATE2.
    /// * `result` - A pointer to a buffer where the created contract address will be stored.
    ///
    /// # Returns
    /// * `i32` - A status code indicating success or failure.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `value`, `code`, `data`,
    /// `salt`, and `result` pointers are valid and point to buffers of sufficient size.
    #[allow(non_snake_case)]
    #[allow(clippy::too_many_arguments)]
    pub fn createContract(value: *const u8, code: *const u8, code_length: u32, data: *const u8,
        data_length: u32, salt: *const u8, is_create2: i32, result: *mut u8) -> i32;

    /// Gets the size of the return data from the last external call.
    ///
    /// # Returns
    /// * `u32` - The size of the return data.
    #[allow(non_snake_case)]
    pub fn getReturnDataSize() -> u32;

    /// Copies the return data from the last external call into a buffer.
    ///
    /// # Parameters
    /// * `result` - A pointer to a buffer where the return data will be stored.
    /// * `data_offset` - The offset within the return data to start copying from.
    /// * `length` - The number of bytes to copy.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `result` pointer
    /// is valid and points to a buffer of sufficient size.
    #[allow(non_snake_case)]
    pub fn returnDataCopy(result: *mut u8, data_offset: u32, length: u32);

    /// Self-destructs the current contract and sends any remaining balance to the specified address.
    ///
    /// # Parameters
    /// * `address` - A pointer to the address to which the remaining balance will be sent.
    ///
    /// # Safety
    /// This function uses raw pointers. The caller must ensure that the `address` pointer
    /// is valid and points to a buffer of sufficient size (20 bytes for an Ethereum address).
    #[allow(non_snake_case)]
    pub fn selfDestruct(address: *const u8);

    /// Gets the ETH balance in wei of the account at the given address.
    /// The semantics are equivalent to that of the EVM's [`BALANCE`] opcode.
    ///
    /// [`BALANCE`]: https://www.evm.codes/#31
    /// dest: pointer to u256 big endian bytes
    #[allow(non_snake_case)]
    pub fn getExternalBalance(address: *const u8, dest: *mut u8);

    /// Reads a 32-byte value from permanent storage. Stylus's storage format is identical to
    /// that of the EVM. This means that, under the hood, this hostio is accessing the 32-byte
    /// value stored in the EVM state trie at offset `key`, which will be `0` when not previously
    /// set. The semantics, then, are equivalent to that of the EVM's [`SLOAD`] opcode.
    ///
    /// Note: the Stylus VM implements storage caching. This means that repeated calls to the same key
    /// will cost less than in the EVM.
    ///
    /// [`SLOAD`]: https://www.evm.codes/#54
    #[allow(non_snake_case)]
    pub fn storageLoad(key: *const u8, dest: *mut u8);

    /// Writes a 32-byte value to the permanent storage cache. Stylus's storage format is identical to that
    /// of the EVM. This means that, under the hood, this hostio represents storing a 32-byte value into
    /// the EVM state trie at offset `key`. Refunds are tabulated exactly as in the EVM. The semantics, then,
    /// are equivalent to that of the EVM's [`SSTORE`] opcode.
    ///
    /// Note: because the value is cached, one must call `storage_flush_cache` to persist it.
    ///
    /// [`SSTORE`]: https://www.evm.codes/#55
    #[allow(non_snake_case)]
    pub fn storageStore(key: *const u8, value: *const u8);

    /// Emits an EVM log with the given number of topics and data, the first bytes of which should
    /// be the 32-byte-aligned topic data. The semantics are equivalent to that of the EVM's
    /// [`LOG0`], [`LOG1`], [`LOG2`], [`LOG3`], and [`LOG4`] opcodes based on the number of topics
    /// specified. Requesting more than `4` topics will induce a revert.
    ///
    /// [`LOG0`]: https://www.evm.codes/#a0
    /// [`LOG1`]: https://www.evm.codes/#a1
    /// [`LOG2`]: https://www.evm.codes/#a2
    /// [`LOG3`]: https://www.evm.codes/#a3
    /// [`LOG4`]: https://www.evm.codes/#a4
    #[allow(non_snake_case)]
    pub fn emitLogEvent(data: *const u8, len: i32, topics: i32, topic1: *const u8, topic2: *const u8, topic3: *const u8, topic4: *const u8);

    /// Gets the address of the account that called the program. For normal L2-to-L2 transactions
    /// the semantics are equivalent to that of the EVM's [`CALLER`] opcode, including in cases
    /// arising from [`DELEGATE_CALL`].
    ///
    /// For L1-to-L2 retryable ticket transactions, the top-level sender's address will be aliased.
    /// See [`Retryable Ticket Address Aliasing`] for more information on how this works.
    ///
    /// [`CALLER`]: https://www.evm.codes/#33
    /// [`DELEGATE_CALL`]: https://www.evm.codes/#f4
    /// [`Retryable Ticket Address Aliasing`]: https://developer.arbitrum.io/arbos/l1-to-l2-messaging#address-aliasing
    #[allow(non_snake_case)]
    pub fn getCaller(sender: *mut u8);

    /// Get the ETH value in wei sent to the program. The semantics are equivalent to that of the
    /// EVM's [`CALLVALUE`] opcode.
    ///
    /// [`CALLVALUE`]: https://www.evm.codes/#34
    /// value is pointer of u256 big endian bytes.
    #[allow(non_snake_case)]
    pub fn getCallValue(value: *mut u8);

    /// Efficiently computes the [`keccak256`] hash of the given preimage.
    /// The semantics are equivalent to that of the EVM's [`SHA3`] opcode.
    ///
    /// [`keccak256`]: https://en.wikipedia.org/wiki/SHA-3
    /// [`SHA3`]: https://www.evm.codes/#20
    pub fn keccak256(bytes: *const u8, len: i32, output: *mut u8);

    /// Efficiently computes the [`sha256`] hash of the given preimage.
    pub fn sha256(bytes: *const u8, len: i32, output: *mut u8);

    /// Reads the program calldata. The semantics are equivalent to that of the EVM's
    /// [`CALLDATA_COPY`] opcode when requesting the entirety of the current call's calldata.
    ///
    /// [`CALLDATA_COPY`]: https://www.evm.codes/#37
    #[allow(non_snake_case)]
    pub fn callDataCopy(dest: *mut u8, data_offset: i32, read_count: i32);
    /// Gets the size of the program calldata. The semantics are equivalent to that of the EVM's
    /// [`CALLDATA_SIZE`] opcode.
    #[allow(non_snake_case)]
    pub fn getCallDataSize() -> i32;

    /// Writes the final return data. If not called before the program exists, the return data will
    /// be 0 bytes long. Note that this hostio does not cause the program to exit, which happens
    /// naturally when `user_entrypoint` returns.
    pub fn finish(data: *const u8, len: i32);
    /// Reverts the program, which will cause the program to exit with a status code of `1`.
    pub fn revert(data: *const u8, len: i32);

    /// Prints a 32-bit integer to the console, which can be either signed or unsigned.
    /// Only available in debug mode.
    pub fn debug_i32(value: i32);
    /// Prints a 64-bit integer to the console, which can be either signed or unsigned.
    /// Only available in debug mode.
    pub fn debug_i64(value: i64);
    /// Prints a UTF-8 encoded string to the console. Only available in debug mode.
    pub fn debug_bytes(bytes: *const u8, len: i32)
}

/// Prints a 32-bit integer to the console, which can be either signed or unsigned.
/// Only available in debug mode.
/// # Safety
pub unsafe fn log_i32(value: i32) {
    unsafe { debug_i32(value) }
}

/// Prints a 64-bit integer to the console, which can be either signed or unsigned.
/// Only available in debug mode.
/// # Safety
pub unsafe fn log_i64(value: i64) {
    unsafe { debug_i64(value) }
}

/// Prints a UTF-8 encoded string to the console. Only available in debug mode.
/// # Safety
pub unsafe fn log_txt(text: *const u8, len: usize) {
    unsafe { debug_bytes(text, len as i32) }
}

macro_rules! wrap_hostio {
    ($(#[$meta:meta])* $name:ident $hostio:ident u64) => {
        wrap_hostio!(@simple $(#[$meta])* $name, $hostio, u64); // uncached
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident bool) => {
        wrap_hostio!(@simple $(#[$meta])* $name, $cache, $hostio, bool);
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident u32) => {
        wrap_hostio!(@simple $(#[$meta])* $name, $cache, $hostio, u32);
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident u64) => {
        wrap_hostio!(@simple $(#[$meta])* $name, $cache, $hostio, u64);
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident usize) => {
        wrap_hostio!(@simple $(#[$meta])* $name, $cache, $hostio, usize);
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident Address) => {
        wrap_hostio!(@convert $(#[$meta])* $name, $cache, $hostio, Address, Address);
    };
    ($(#[$meta:meta])* $name:ident $cache:ident $hostio:ident U256) => {
        wrap_hostio!(@convert $(#[$meta])* $name, $cache, $hostio, B256, U256);
    };
    (@simple $(#[$meta:meta])* $name:ident, $hostio:ident, $ty:ident) => {
        $(#[$meta])*
        #[deprecated(
            since = "0.8.0",
            note = "Use the .vm() method available on Stylus contracts instead to access host environment methods"
        )]
        pub fn $name() -> $ty {
            unsafe { $ty::from(hostio::$hostio()) }
        }
    };
    (@simple $(#[$meta:meta])* $name:ident, $cache:ident, $hostio:ident, $ty:ident) => {
        cfg_if::cfg_if! {
            if #[cfg(feature = "hostio-caching")] {
                $(#[$meta])*
                #[deprecated(
                    since = "0.8.0",
                    note = "Use the .vm() method available on Stylus contracts instead to access host environment methods"
                )]
                pub fn $name() -> $ty {
                    $cache.get()
                }
                pub(crate) static $cache: hostio::CachedOption<$ty> = hostio::CachedOption::new(|| unsafe { hostio::$hostio() });
            } else {
                wrap_hostio!(@simple $(#[$meta])* $name, $hostio, $ty); // uncached
            }
        }
    };
    (@convert $(#[$meta:meta])* $name:ident, $hostio:ident, $from:ident, $ty:ident) => {
        $(#[$meta])*
        #[deprecated(
            since = "0.8.0",
            note = "Use the .vm() method available on Stylus contracts instead to access host environment methods"
        )]
        pub fn $name() -> $ty {
            let mut data = $from::ZERO;
            unsafe { hostio::$hostio(data.as_mut_ptr()) };
            data.into()
        }
    };
    (@convert $(#[$meta:meta])* $name:ident, $cache:ident, $hostio:ident, $from:ident, $ty:ident) => {
        cfg_if::cfg_if! {
            if #[cfg(feature = "hostio-caching")] {
                $(#[$meta])*
                #[deprecated(
                    since = "0.8.0",
                    note = "Use the .vm() method available on Stylus contracts instead to access host environment methods"
                )]
                pub fn $name() -> $ty {
                    $cache.get()
                }
                pub(crate) static $cache: hostio::CachedOption<$ty> = hostio::CachedOption::new(|| {
                    let mut data = $from::ZERO;
                    unsafe { hostio::$hostio(data.as_mut_ptr()) };
                    data.into()
                });
            } else {
                wrap_hostio!(@convert $(#[$meta])* $name, $hostio, $from, $ty); // uncached
            }
        }
    };
}

pub(crate) use wrap_hostio;

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;

use crate::as_u64_saturated;

/// Caches a value to avoid paying for hostio invocations.
pub(crate) struct CachedOption<T: Copy> {
    value: UnsafeCell<MaybeUninit<T>>,
    initialized: UnsafeCell<bool>,
    loader: fn() -> T,
}

impl<T: Copy> CachedOption<T> {
    /// Creates a new [`CachedOption`], which will use the `loader` during `get`.
    pub const fn new(loader: fn() -> T) -> Self {
        Self {
            value: UnsafeCell::new(MaybeUninit::uninit()),
            initialized: UnsafeCell::new(false),
            loader,
        }
    }

    /// # Safety
    /// Must only be called from a single-threaded context.
    pub fn get(&self) -> T {
        unsafe {
            if !*self.initialized.get() {
                let value = (self.loader)();
                (*self.value.get()).write(value);
                *self.initialized.get() = true;
                value
            } else {
                (*self.value.get()).assume_init()
            }
        }
    }

    /// # Safety
    /// Must only be called from a single-threaded context.
    pub fn set(&self, value: T) {
        unsafe {
            (*self.value.get()).write(value);
            *self.initialized.get() = true;
        }
    }
}

// Required to use in statics even in single-threaded context.
unsafe impl<T: Copy> Sync for CachedOption<T> {}
