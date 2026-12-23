//! Risk scoring for findings.
//!
//! Remediation classification lives in
//! [`sentinella_types::remediation::RemediationClass::for_finding`] — call that directly.
//! This module used to reimplement it as `remediation_class()`, before PR #17 landed the
//! canonical version; Shrijib's review on PR #9 flagged it as dead code to remove rather
//! than keep in sync by hand, since the console's "why this fix" text mirrors the real one.
//!
//! TODO: `risk_level` scoring (NIST-aligned Primitive x Usage x Location table, per
//! Shrijib's 2026-12-23 answer) is not implemented yet.
