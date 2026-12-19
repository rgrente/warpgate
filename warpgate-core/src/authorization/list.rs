use std::collections::HashSet;

use sea_orm::DatabaseConnection;
use uuid::Uuid;
use warpgate_common::authzen::{
    AuthzenBatchEvaluationsRequest, AuthzenListingEndpoints, AuthzenResourceSearchRequest,
    AuthzenTargetResource,
};
use warpgate_common::{AuthorizationMode, Target, TargetId, UserId, WarpgateError};

use super::ExternalAuthorizer;
use super::audit;
use super::proof::{AuthorizationProofSource, SubjectLookupError};

const SEARCH_PAGE_LIMIT: u64 = 100;
const SEARCH_MAX_PAGES: usize = 10;
const SEARCH_MAX_RESULTS: usize = 1_000;

/// Typed error returned by [`super::TargetAuthorizer::list_authorized_target_ids`].
///
/// Maps directly onto HTTP `401` (`ExpiredIdentity` / `ChangedIdentity`),
/// `403` (`MissingIdentity`), and `503` (`PdpUnavailable` / `InvalidTargetId`),
/// preserving the gateway & external portal contract (`MEA-39`).
#[derive(Debug, thiserror::Error)]
pub enum TargetListError {
    #[error("verified identity is unavailable")]
    MissingIdentity,
    #[error("verified OIDC session expired")]
    ExpiredIdentity,
    #[error("verified identity changed during target listing")]
    ChangedIdentity,
    #[error("external authorization target listing failed")]
    PdpUnavailable,
    #[error("external authorization target listing returned an invalid target ID")]
    InvalidTargetId,
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

pub(crate) async fn list_external_target_ids(
    ext: &ExternalAuthorizer,
    db: &DatabaseConnection,
    user_id: UserId,
    candidates: &[Target],
    proof: &AuthorizationProofSource,
) -> Result<HashSet<TargetId>, TargetListError> {
    let result = list_external_target_ids_inner(ext, db, user_id, candidates, proof).await;
    if let Err(err) = &result {
        audit::emit_operational_failure(
            AuthorizationMode::External,
            "targets_list",
            Some(proof.session_id()),
            user_id,
            None,
            None,
            &err.to_string(),
        );
    }
    result
}

async fn list_external_target_ids_inner(
    ext: &ExternalAuthorizer,
    db: &DatabaseConnection,
    user_id: UserId,
    candidates: &[Target],
    proof: &AuthorizationProofSource,
) -> Result<HashSet<TargetId>, TargetListError> {
    let subject = proof
        .extract_listing_subject(db, user_id, ext.native_approval_ttl, &ext.forward_claims)
        .await
        .map_err(|err| match err {
            SubjectLookupError::Expired => TargetListError::ExpiredIdentity,
            SubjectLookupError::Missing => TargetListError::MissingIdentity,
        })?;

    let mut parsed_ids: HashSet<TargetId> = match &ext.listing {
        AuthzenListingEndpoints::ResourceSearch { search, .. } => {
            let ids = ext
                .client
                .search_resources(&AuthzenResourceSearchRequest {
                    endpoint: search.clone(),
                    subject: subject.clone(),
                    vocabulary: ext.vocabulary.clone(),
                    page_limit: SEARCH_PAGE_LIMIT,
                    max_pages: SEARCH_MAX_PAGES,
                    max_results: SEARCH_MAX_RESULTS,
                })
                .await
                .map_err(|_| TargetListError::PdpUnavailable)?;
            ids.into_iter()
                .map(|id| {
                    id.parse::<Uuid>()
                        .map(TargetId)
                        .map_err(|_| TargetListError::InvalidTargetId)
                })
                .collect::<Result<HashSet<_>, _>>()?
        }
        AuthzenListingEndpoints::BatchEvaluations { evaluations } => {
            let resources = candidates
                .iter()
                .map(|t| AuthzenTargetResource {
                    target_id: t.id.0,
                    protocol: t.options.protocol(),
                })
                .collect();
            let ids = ext
                .client
                .evaluate_batch(&AuthzenBatchEvaluationsRequest {
                    endpoint: evaluations.clone(),
                    subject: subject.clone(),
                    vocabulary: ext.vocabulary.clone(),
                    resources,
                })
                .await
                .map_err(|_| TargetListError::PdpUnavailable)?;
            ids.into_iter().map(TargetId).collect()
        }
    };

    // Re-read the verified identity after all pages / batch evaluations have
    // returned, rejecting expiry, logout, or claim drift during PDP I/O.
    match proof
        .extract_listing_subject(db, user_id, ext.native_approval_ttl, &ext.forward_claims)
        .await
    {
        Ok(fresh) if fresh == subject => {}
        Err(SubjectLookupError::Expired) => return Err(TargetListError::ExpiredIdentity),
        _ => return Err(TargetListError::ChangedIdentity),
    }

    let candidate_ids: HashSet<TargetId> = candidates.iter().map(|t| t.id).collect();
    parsed_ids.retain(|id| candidate_ids.contains(id));
    Ok(parsed_ids)
}
