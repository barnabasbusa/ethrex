//! EIP-8148 request-extraction tests driven through `extract_all_requests_levm`.
//!
//! Prototype behaviour: from Hegota, on a chain whose state has code at the set
//! sweep threshold predeploy, a block makes one system call to it after the
//! EIP-8483 registrations and appends the output as a request of type 0x07. A
//! chain without the predeploy makes no call; a failed call invalidates the block.

use bytes::Bytes;
use ethrex_common::{
    Address, H256, NativeCrypto, U256,
    constants::{EMPTY_TRIE_HASH, SYSTEM_ADDRESS},
    types::{
        Account, AccountState, BlockHeader, ChainConfig, Code, CodeMetadata, requests::Requests,
    },
};
use ethrex_levm::{
    db::{Database, gen_db::GeneralizedDatabase},
    errors::DatabaseError,
    vm::VMType,
};
use ethrex_vm::EvmError;
use ethrex_vm::backends::levm::extract_all_requests_levm;
use ethrex_vm::system_contracts::{
    BUILDER_DEPOSIT_CONTRACT_ADDRESS, BUILDER_EXIT_CONTRACT_ADDRESS,
    BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS, CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS,
    SWEEP_THRESHOLD_REQUEST_PREDEPLOY_ADDRESS, VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS,
    WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS,
};
use rustc_hash::FxHashMap;
use std::sync::Arc;

// ==================== Test Database ====================

/// In-memory DB for the extraction tests. Unlike the shared `test_db`, this one
/// carries a configurable `ChainConfig` so the Hegota fork gate can be toggled.
struct TestDatabase {
    accounts: FxHashMap<Address, Account>,
    chain_config: ChainConfig,
}

impl TestDatabase {
    fn new(chain_config: ChainConfig) -> Self {
        Self {
            accounts: FxHashMap::default(),
            chain_config,
        }
    }

    fn with_account(mut self, address: Address, account: Account) -> Self {
        self.accounts.insert(address, account);
        self
    }
}

impl Database for TestDatabase {
    fn get_account_state(&self, address: Address) -> Result<AccountState, DatabaseError> {
        Ok(self
            .accounts
            .get(&address)
            .map(|acc| AccountState {
                nonce: acc.info.nonce,
                balance: acc.info.balance,
                storage_root: *EMPTY_TRIE_HASH,
                code_hash: acc.info.code_hash,
            })
            .unwrap_or_default())
    }

    fn get_storage_value(&self, address: Address, key: H256) -> Result<U256, DatabaseError> {
        Ok(self
            .accounts
            .get(&address)
            .and_then(|acc| acc.storage.get(&key).copied())
            .unwrap_or_default())
    }

    fn get_block_hash(&self, _block_number: u64) -> Result<H256, DatabaseError> {
        Ok(H256::zero())
    }

    fn get_chain_config(&self) -> Result<ChainConfig, DatabaseError> {
        Ok(self.chain_config)
    }

    fn get_account_code(&self, code_hash: H256) -> Result<Code, DatabaseError> {
        for acc in self.accounts.values() {
            if acc.info.code_hash == code_hash {
                return Ok(acc.code.clone());
            }
        }
        Ok(Code::default())
    }

    fn get_code_metadata(&self, code_hash: H256) -> Result<CodeMetadata, DatabaseError> {
        for acc in self.accounts.values() {
            if acc.info.code_hash == code_hash {
                return Ok(CodeMetadata {
                    length: acc.code.len() as u64,
                });
            }
        }
        Ok(CodeMetadata { length: 0 })
    }
}

// ==================== Helpers ====================

/// Halts successfully with empty output.
const STOP_BYTECODE: [u8; 1] = [0x00];

/// PUSH0 PUSH0 REVERT.
const REVERT_BYTECODE: [u8; 3] = [0x5f, 0x5f, 0xfd];

/// Returns what the system call looks like from inside: the caller (20 bytes),
/// the calldata size (32 bytes) and the gas left (32 bytes).
const CALL_PROBE_BYTECODE: [u8; 16] = [
    0x33, 0x5f, 0x52, // MSTORE(0, CALLER)
    0x36, 0x60, 0x20, 0x52, // MSTORE(32, CALLDATASIZE)
    0x5a, 0x60, 0x40, 0x52, // MSTORE(64, GAS)
    0x60, 0x54, 0x60, 0x0c, 0xf3, // RETURN(12, 84)
];

fn predeploy(code: &[u8]) -> Account {
    Account::new(
        U256::zero(),
        Code::from_bytecode(Bytes::copy_from_slice(code), &NativeCrypto),
        1,
        FxHashMap::default(),
    )
}

fn header() -> BlockHeader {
    BlockHeader {
        number: 1,
        timestamp: 0,
        gas_limit: 60_000_000,
        ..Default::default()
    }
}

fn chain_config(hegota_time: Option<u64>) -> ChainConfig {
    ChainConfig {
        prague_time: Some(0),
        amsterdam_time: Some(0),
        hegota_time,
        ..Default::default()
    }
}

/// Every request predeploy halting with empty output, and the EIP-8148 one
/// with `sweep_threshold_code` when given.
fn db(hegota_time: Option<u64>, sweep_threshold_code: Option<&[u8]>) -> GeneralizedDatabase {
    let stop = &STOP_BYTECODE[..];
    let mut test_db = TestDatabase::new(chain_config(hegota_time));
    for address in [
        WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS.address,
        CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS.address,
        BUILDER_DEPOSIT_CONTRACT_ADDRESS.address,
        BUILDER_EXIT_CONTRACT_ADDRESS.address,
        VALIDATOR_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS.address,
        BUILDER_PQ_REGISTRATION_REQUEST_PREDEPLOY_ADDRESS.address,
    ] {
        test_db = test_db.with_account(address, predeploy(stop));
    }
    if let Some(code) = sweep_threshold_code {
        test_db = test_db.with_account(
            SWEEP_THRESHOLD_REQUEST_PREDEPLOY_ADDRESS.address,
            predeploy(code),
        );
    }
    GeneralizedDatabase::new(Arc::new(test_db))
}

fn extract(db: &mut GeneralizedDatabase) -> Result<Vec<Requests>, EvmError> {
    extract_all_requests_levm(&[], db, &header(), VMType::L1, &NativeCrypto)
}

// ==================== Tests ====================

#[test]
fn hegota_appends_sweep_threshold_requests_after_pq_registrations() {
    let requests = extract(&mut db(Some(0), Some(&CALL_PROBE_BYTECODE))).expect("ok");

    assert_eq!(requests.len(), 8);
    assert!(matches!(requests[6], Requests::BuilderPqRegistration(_)));
    let Requests::SweepThreshold(output) = &requests[7] else {
        panic!("expected sweep threshold requests, got {:?}", requests[7]);
    };
    assert_eq!(&output[..20], SYSTEM_ADDRESS.as_bytes());
    assert_eq!(U256::from_big_endian(&output[20..52]), U256::zero());
}

#[test]
fn a_chain_without_the_sweep_threshold_predeploy_makes_no_call() {
    let requests = extract(&mut db(Some(0), None)).expect("ok");

    assert_eq!(requests.len(), 7);
    assert!(matches!(requests[6], Requests::BuilderPqRegistration(_)));
}

#[test]
fn amsterdam_makes_no_sweep_threshold_call() {
    let requests = extract(&mut db(None, Some(&REVERT_BYTECODE))).expect("ok");

    assert_eq!(requests.len(), 5);
}

#[test]
fn a_reverting_sweep_threshold_predeploy_invalidates_the_block() {
    let result = extract(&mut db(Some(0), Some(&REVERT_BYTECODE)));

    assert!(matches!(result, Err(EvmError::SystemContractCallFailed(_))));
}

#[test]
fn sweep_threshold_requests_encode_with_type_7() {
    let encoded = Requests::SweepThreshold(vec![0xcc]).encode();

    assert_eq!(encoded.0.as_ref(), &[0x07, 0xcc]);
}
