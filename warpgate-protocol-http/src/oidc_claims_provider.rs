use std::sync::Arc;

use poem::session::Session;
use uuid::Uuid;
use warpgate_common::{UserId, UserSessionId};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::authorization::{
    AuthorizationProofSource, HttpOidcClaimsProvider, SubjectLookupError,
};
use warpgate_sso::VerifiedOidcClaims;

use crate::common::SessionExt;

/// Thin `'static + Send + Sync` adapter exposing live verified OIDC claims from
/// a Poem `Session` to [`warpgate_core::authorization::TargetAuthorizer`] (`M2`).
///
/// Rejects `RequestAuthorization::UserToken`, `AdminToken`, and `Ticket`
/// fail-closed (`D2`).
pub(crate) struct PoemHttpOidcClaimsProvider {
    session: Session,
    auth: RequestAuthorization,
}

impl PoemHttpOidcClaimsProvider {
    pub(crate) const fn new(session: Session, auth: RequestAuthorization) -> Self {
        Self { session, auth }
    }

    pub(crate) fn proof_source(
        session: &Session,
        auth: &RequestAuthorization,
    ) -> AuthorizationProofSource {
        let session_id = session
            .get_session_id()
            .unwrap_or_else(|| UserSessionId(Uuid::nil()));
        AuthorizationProofSource::HttpSession {
            session_id,
            claims: Arc::new(Self::new(session.clone(), auth.clone())),
        }
    }
}

impl HttpOidcClaimsProvider for PoemHttpOidcClaimsProvider {
    fn verified_claims(
        &self,
        user_id: UserId,
        session_id: UserSessionId,
    ) -> Result<VerifiedOidcClaims, SubjectLookupError> {
        let RequestAuthorization::Session(SessionAuthorization::User {
            user_id: auth_user_id,
            ..
        }) = &self.auth
        else {
            return Err(SubjectLookupError::Missing);
        };
        if *auth_user_id != user_id {
            return Err(SubjectLookupError::Missing);
        }
        let current_session_id = self
            .session
            .get_session_id()
            .ok_or(SubjectLookupError::Missing)?;
        if current_session_id != session_id {
            return Err(SubjectLookupError::Missing);
        }
        let state = self
            .session
            .get_sso_login_state()
            .ok_or(SubjectLookupError::Missing)?;
        let claims = state
            .claims_for(user_id, session_id)
            .ok_or(SubjectLookupError::Missing)?;
        Ok(claims.clone())
    }
}
