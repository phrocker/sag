//! Lexer, parser, source spans and AST for the SAG message grammar.
//!
//! This crate ports the legacy wire grammar (`src/main/antlr4/SAG.g4`, release
//! 1.2.3). Its behaviour is pinned by the compatibility corpus in `corpus/`.
//!
//! Parsing never conveys authority. This crate must not depend on
//! `sag-authority`, `sag-ir`, `sag-model` or any runtime crate; the rule is
//! enforced by `scripts/check_crate_boundaries.py`.
//!
//! Status: empty. Implementation is milestone M1 of RFC-0001.
