//! Read-only extraction of BIP340 key-path Schnorr signatures from Taproot
//! inputs in the Bitcoin blockchain.
//!
//! The default scanner/verifier path only reads public chain data
//! (transactions, witnesses, previous outputs) and produces verified signature
//! records for offline statistical analysis. The optional `recovery` module
//! implements offline weak-nonce checks on already-collected records and writes
//! recovered keys to a local, secret JSONL file. It never signs or broadcasts.

pub mod blkdir;
pub mod extract;
pub mod funding;
pub mod lattice;
pub mod model;
pub mod output;
pub mod recovery;
pub mod rpc;
pub mod scan;
pub mod verify;
