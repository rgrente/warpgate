//! A small, policy-agnostic client and configuration layer for the AuthZEN
//! Evaluation, Resource Search, and Batch Evaluations APIs.
//!
//! Configuration is sourced exclusively from `warpgate.yaml` (`AuthorizationConfig`)
//! and validated fail-fast at startup into [`AuthzenSettings`]. No environment
//! variables or process-global singletons are read or mutated here.

mod client;
mod types;

#[cfg(test)]
mod tests;

pub use client::AuthzenClient;
pub use types::{
    AuthorizationConfigError, AuthorizationDecisionService, AuthzenAction,
    AuthzenBatchEvaluationsRequest, AuthzenClientError, AuthzenDecisionRequest,
    AuthzenListingEndpoints, AuthzenResourceSearchRequest, AuthzenResourceType, AuthzenSettings,
    AuthzenSubject, AuthzenTargetResource, AuthzenTargetVocabulary, AuthzenTimeouts,
    MAX_AUTHZEN_CUSTOM_HEADERS, MAX_FORWARDED_CLAIMS, MAX_NATIVE_APPROVAL_TTL_SECS,
    MIN_NATIVE_APPROVAL_TTL_SECS, RESERVED_AUTHZEN_HTTP_HEADERS, RESERVED_AUTHZEN_SUBJECT_CLAIMS,
    filter_forwarded_claims, protocol_name, validate_custom_headers, validate_forward_claims,
    validate_resource_search_endpoint,
};
