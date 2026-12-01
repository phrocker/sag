//! Executable transition semantics: the abstract state machine and its
//! `step` function (RFC-0001 section 5, requirements R2 to R5).
//!
//! `no_std + alloc`. This crate contains no networking, WASM, database or
//! credential code. The analysis, the compiler's checks and the runtime take
//! their expected behaviour from it.
//!
//! Status: empty. Implementation is milestone M2 of RFC-0001.

#![no_std]

extern crate alloc;
