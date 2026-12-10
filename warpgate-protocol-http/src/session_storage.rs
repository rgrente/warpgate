use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use data_encoding::BASE64URL_NOPAD;
use poem::error::InternalServerError;
use poem::middleware::{CookieJarManager, CookieJarManagerEndpoint};
use poem::session::{CookieConfig, Session, SessionStatus, SessionStorage};
use poem::{Endpoint, Middleware, Request};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
};
use serde_json::Value;
use time::OffsetDateTime;
use tracing::error;
use uuid::Uuid;
use warpgate_common::{UserSessionId, WarpgateError};
use warpgate_db_entities::{HttpSession, UserSession, begin_write};

use crate::SsoLoginState;
use crate::session::SESSION_ID_SESSION_KEY;

/// The database-backed [`SessionStorage`] behind poem's session middleware:
/// browser sessions live in `http_sessions`, shared by every node, and a
/// stored row is what keeps its user session alive.
#[derive(Clone)]
pub struct SharedSessionStorage {
    db: DatabaseConnection,
    recently_loaded: Arc<std::sync::Mutex<RecentlyLoaded>>,
}

/// Storage ids this node has served through `load_session`. `update_session`
/// consults it to tell a loaded session's write-back (update-only, so a row
/// removed or rotated mid-request stays gone) from a fresh session's first
/// write (insert) — poem's storage trait itself carries no such context. Loads
/// and their write-backs happen on the same node, so a node-local set suffices.
///
/// Ids are never removed individually — a removed or rotated row's id must
/// stay known precisely so a stale concurrent request's write-back updates
/// nothing instead of re-inserting it. Two generations, swapped on an interval
/// that dwarfs any request's lifetime, bound the memory instead; ids are
/// random and never reused, so a lingering one can only match those stale
/// write-backs.
struct RecentlyLoaded {
    current: HashSet<String>,
    previous: HashSet<String>,
    swapped_at: Instant,
}

const RECENTLY_LOADED_SWAP_INTERVAL: Duration = Duration::from_secs(3600);

impl RecentlyLoaded {
    fn new() -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            swapped_at: Instant::now(),
        }
    }

    fn record(&mut self, id: &str) {
        if self.swapped_at.elapsed() >= RECENTLY_LOADED_SWAP_INTERVAL {
            self.previous = std::mem::take(&mut self.current);
            self.swapped_at = Instant::now();
        }
        self.current.insert(id.to_owned());
    }

    fn contains(&self, id: &str) -> bool {
        self.current.contains(id) || self.previous.contains(id)
    }
}

const SESSION_TOUCH_SESSION_KEY: &str = "touched_at";
const SESSION_TOUCH_DEBOUNCE_SECONDS: i64 = 60;

/// Dirties an active browser session at most once a minute, so the middleware
/// writes it back and the row's `Updated` stays ahead of [`SharedSessionStorage::gc`]
/// while the browser keeps making requests.
pub fn mark_session_active(session: &Session) {
    if session.is_empty() {
        return;
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let touched = session.get::<i64>(SESSION_TOUCH_SESSION_KEY).unwrap_or(0);
    if now - touched >= SESSION_TOUCH_DEBOUNCE_SECONDS {
        session.set(SESSION_TOUCH_SESSION_KEY, now);
    }
}

impl SharedSessionStorage {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            recently_loaded: Arc::new(std::sync::Mutex::new(RecentlyLoaded::new())),
        }
    }

    fn record_loaded(&self, id: &str) {
        if let Ok(mut set) = self.recently_loaded.lock() {
            set.record(id);
        }
    }

    fn was_loaded(&self, id: &str) -> bool {
        self.recently_loaded
            .lock()
            .map_or(false, |set| set.contains(id))
    }

    /// Replaces `session`'s contents with the stored row.
    ///
    /// Forwarding a request to a peer leaves this node holding the copy of the
    /// browser session it loaded before the hop, and the session middleware
    /// writes that copy back at the end of the request — over whatever the peer
    /// stored meanwhile, such as the authorization from a login the peer just
    /// completed. Adopting the stored row makes that write-back a no-op.
    pub async fn adopt_stored(
        &self,
        stored_id: Option<String>,
        session: &Session,
    ) -> poem::Result<()> {
        let Some(id) = stored_id else {
            return Ok(());
        };
        let Some(entries) = self.load_session(&id).await? else {
            session.purge();
            return Ok(());
        };
        // Leaving the session untouched keeps its status `Unchanged`, so a
        // forwarded request the peer did not alter costs no write-back.
        if entries == session.entries() {
            return Ok(());
        }
        session.clear();
        for (key, value) in entries {
            session.set(&key, value);
        }
        Ok(())
    }

    pub async fn gc(&self, max_age: Duration) -> Result<(), WarpgateError> {
        let now = OffsetDateTime::now_utc();
        let expired = Condition::any()
            .add(HttpSession::Column::Expires.lt(now))
            .add(HttpSession::Column::Updated.lt(now - max_age));
        let rows = HttpSession::Entity::find()
            .filter(expired.clone())
            .all(&self.db)
            .await?;
        for row in rows {
            if let Err(error) = self.remove_stored_row(&row.id, Some((now, max_age))).await {
                error!(%error, id = %row.id, "Could not remove an expired browser session");
            }
        }
        Ok(())
    }

    // this keeps websocket sessions 'alive' without an HTTP request to refresh them
    pub async fn touch(&self, ids: &[UserSessionId]) -> Result<(), WarpgateError> {
        if ids.is_empty() {
            return Ok(());
        }
        HttpSession::Entity::update_many()
            .col_expr(
                HttpSession::Column::Updated,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(HttpSession::Column::UserSessionId.is_in(ids.iter().copied()))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    fn row_is_expired(row: &HttpSession::Model, now: OffsetDateTime, max_age: Duration) -> bool {
        row.expires.is_some_and(|expires| expires < now) || row.updated < now - max_age
    }

    /// Removes one browser-session backing. The parent row serializes this with
    /// renewals and other removals; the login ends only when the removed row was
    /// its final backing.
    async fn remove_stored_row(
        &self,
        session_id: &str,
        only_if_expired: Option<(OffsetDateTime, Duration)>,
    ) -> Result<(), WarpgateError> {
        let transaction = begin_write(&self.db).await?;
        let Some(initial) = HttpSession::Entity::find_by_id(session_id.to_owned())
            .one(&transaction)
            .await?
        else {
            transaction.commit().await?;
            return Ok(());
        };

        let user_session_id = initial.user_session_id;
        if let Some(id) = user_session_id {
            UserSession::lock_for_update(&transaction, id).await?;
        }

        // Re-read after taking the parent lock: a request that was already
        // updating this backing may have refreshed it before we acquired the
        // lock, in which case GC must leave it alone.
        let Some(current) = HttpSession::Entity::find_by_id(session_id.to_owned())
            .one(&transaction)
            .await?
        else {
            transaction.commit().await?;
            return Ok(());
        };
        if let Some((now, max_age)) = only_if_expired
            && !Self::row_is_expired(&current, now, max_age)
        {
            transaction.commit().await?;
            return Ok(());
        }

        HttpSession::Entity::delete_by_id(session_id.to_owned())
            .exec(&transaction)
            .await?;

        let ended = if let Some(id) = user_session_id {
            let remaining = HttpSession::Entity::find()
                .filter(HttpSession::Column::UserSessionId.eq(id))
                .count(&transaction)
                .await?;
            if remaining == 0 {
                Some(UserSession::mark_ended_in_transaction(&transaction, id).await?)
            } else {
                None
            }
        } else {
            None
        };

        transaction.commit().await?;
        if let Some(ended) = ended {
            warpgate_core::user_sessions::settle(ended, &self.db).await;
        }
        Ok(())
    }

    fn user_session_id_of(entries: &BTreeMap<String, Value>) -> Option<UserSessionId> {
        entries
            .get(SESSION_ID_SESSION_KEY)
            .and_then(|value| serde_json::from_value::<UserSessionId>(value.clone()).ok())
    }

    fn extract_sso_columns(entries: &BTreeMap<String, Value>) -> (Option<String>, Option<String>, Option<String>) {
        // enforce column length for SSO state values
        let sso = SsoLoginState::from_session_entries(entries)
            .and_then(|state| Some((state.provider, state.subject?, state.sid)));
        let fits = |value: &String| value.len() <= HttpSession::SSO_COLUMN_MAX_LENGTH;
        match sso {
            Some((provider, sub, sid)) => (
                Some(provider).filter(fits),
                Some(sub).filter(fits),
                sid.filter(fits),
            ),
            None => (None, None, None),
        }
    }

    /// Atomically consumes `old_id` and persists `new_id` with `entries` in a
    /// single transaction. Returns `Ok(true)` only for the single winner that
    /// deleted `old_id`; concurrent rotations or calls after removal return
    /// `Ok(false)` without creating a replacement row.
    pub async fn rotate_session(
        &self,
        old_id: &str,
        new_id: &str,
        entries: &BTreeMap<String, Value>,
        expires: Option<Duration>,
    ) -> Result<bool, WarpgateError> {
        let now = OffsetDateTime::now_utc();
        let data = serde_json::to_string(entries)?;
        let new_user_session_id = Self::user_session_id_of(entries);
        let (sso_provider, sso_subject, sso_sid) = Self::extract_sso_columns(entries);

        let transaction = begin_write(&self.db).await?;
        let Some(old_row) = HttpSession::Entity::find_by_id(old_id.to_owned())
            .one(&transaction)
            .await?
        else {
            transaction.commit().await?;
            return Ok(false);
        };

        let old_user_session_id = old_row.user_session_id;
        let mut lock_ids = Vec::with_capacity(2);
        if let Some(id) = old_user_session_id {
            lock_ids.push(id);
        }
        if let Some(id) = new_user_session_id
            && Some(id) != old_user_session_id
        {
            lock_ids.push(id);
        }
        lock_ids.sort_by_key(|id| id.0);
        for id in lock_ids {
            let parent = UserSession::lock_for_update(&transaction, id).await?;
            if Some(id) == new_user_session_id
                && parent.is_none_or(|parent| parent.ended.is_some())
            {
                transaction.commit().await?;
                return Ok(false);
            }
        }

        let deleted = HttpSession::Entity::delete_by_id(old_id.to_owned())
            .exec(&transaction)
            .await?;
        if deleted.rows_affected == 0 {
            transaction.commit().await?;
            return Ok(false);
        }

        let ended = if let Some(id) = old_user_session_id
            && Some(id) != new_user_session_id
        {
            let remaining = HttpSession::Entity::find()
                .filter(HttpSession::Column::UserSessionId.eq(id))
                .count(&transaction)
                .await?;
            if remaining == 0 {
                Some(UserSession::mark_ended_in_transaction(&transaction, id).await?)
            } else {
                None
            }
        } else {
            None
        };

        let model = HttpSession::ActiveModel {
            id: Set(new_id.to_owned()),
            expires: Set(expires.map(|d| now + d)),
            data: Set(data),
            updated: Set(now),
            user_session_id: Set(new_user_session_id),
            sso_provider: Set(sso_provider),
            sso_subject: Set(sso_subject),
            sso_sid: Set(sso_sid),
        };
        HttpSession::Entity::insert(model)
            .exec_without_returning(&transaction)
            .await?;

        transaction.commit().await?;
        if let Some(ended) = ended {
            warpgate_core::user_sessions::settle(ended, &self.db).await;
        }
        Ok(true)
    }
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    BASE64URL_NOPAD.encode(&bytes)
}

/// Warpgate-owned replacement for poem's `ServerSession` that performs
/// single-winner atomic rotation through [`SharedSessionStorage::rotate_session`].
pub struct SharedServerSession {
    config: Arc<CookieConfig>,
    storage: Arc<SharedSessionStorage>,
    ttl: Option<Duration>,
}

impl SharedServerSession {
    pub fn new(config: CookieConfig, storage: SharedSessionStorage, ttl: Option<Duration>) -> Self {
        Self {
            config: Arc::new(config),
            storage: Arc::new(storage),
            ttl,
        }
    }
}

impl<E: Endpoint> Middleware<E> for SharedServerSession {
    type Output = CookieJarManagerEndpoint<SharedServerSessionEndpoint<E>>;

    fn transform(&self, ep: E) -> Self::Output {
        CookieJarManager::new().transform(SharedServerSessionEndpoint {
            inner: ep,
            config: self.config.clone(),
            storage: self.storage.clone(),
            ttl: self.ttl,
        })
    }
}

pub struct SharedServerSessionEndpoint<E> {
    inner: E,
    config: Arc<CookieConfig>,
    storage: Arc<SharedSessionStorage>,
    ttl: Option<Duration>,
}

impl<E: Endpoint> Endpoint for SharedServerSessionEndpoint<E> {
    type Output = E::Output;

    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        let cookie_jar = req.cookie().clone();
        let mut session_id = self.config.get_cookie_value(&cookie_jar);
        let (session, loaded_entries) = match &session_id {
            Some(id) => match self.storage.load_session(id).await? {
                Some(entries) => {
                    let session = Session::default();
                    for (key, value) in &entries {
                        session.set(key, value);
                    }
                    (session, Some(entries))
                }
                None => {
                    session_id = None;
                    (Session::default(), None)
                }
            },
            None => (Session::default(), None),
        };

        req.extensions_mut().insert(session.clone());
        let resp = self.inner.call(req).await?;

        match session.status() {
            SessionStatus::Changed => match session_id {
                Some(session_id) => {
                    let current = session.entries();
                    if loaded_entries.as_ref() != Some(&current) {
                        self.storage
                            .update_session(&session_id, &current, self.ttl)
                            .await?;
                    }
                }
                None => {
                    let session_id = generate_session_id();
                    self.config.set_cookie_value(&cookie_jar, &session_id);
                    self.storage
                        .update_session(&session_id, &session.entries(), self.ttl)
                        .await?;
                }
            },
            SessionStatus::Renewed => match session_id {
                Some(old_id) => {
                    let new_id = generate_session_id();
                    if self
                        .storage
                        .rotate_session(&old_id, &new_id, &session.entries(), self.ttl)
                        .await
                        .map_err(InternalServerError)?
                    {
                        self.config.set_cookie_value(&cookie_jar, &new_id);
                    }
                }
                None => {
                    let new_id = generate_session_id();
                    self.config.set_cookie_value(&cookie_jar, &new_id);
                    self.storage
                        .update_session(&new_id, &session.entries(), self.ttl)
                        .await?;
                }
            },
            SessionStatus::Purged => {
                if let Some(session_id) = session_id {
                    self.storage.remove_session(&session_id).await?;
                    self.config.remove_cookie(&cookie_jar);
                }
            }
            SessionStatus::Unchanged => {}
        }

        Ok(resp)
    }
}

impl SessionStorage for SharedSessionStorage {
    async fn load_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> poem::Result<Option<BTreeMap<String, Value>>> {
        let Some(model) = HttpSession::Entity::find_by_id(session_id.to_owned())
            .one(&self.db)
            .await
            .context("HTTP session not found")?
        else {
            return Ok(None);
        };

        if model
            .expires
            .is_some_and(|e| e <= OffsetDateTime::now_utc())
        {
            return Ok(None);
        }

        let entries: BTreeMap<String, Value> =
            serde_json::from_str(&model.data).map_err(InternalServerError)?;
        self.record_loaded(session_id);
        Ok(Some(entries))
    }

    /// Insert or update a session.
    async fn update_session<'a>(
        &'a self,
        session_id: &'a str,
        entries: &'a BTreeMap<String, Value>,
        expires: Option<Duration>,
    ) -> poem::Result<()> {
        let now = OffsetDateTime::now_utc();
        let data = serde_json::to_string(entries).map_err(InternalServerError)?;
        let user_session_id = Self::user_session_id_of(entries);

        let (sso_provider, sso_subject, sso_sid) = {
            // enforce column length for SSO state values
            let sso = SsoLoginState::from_session_entries(entries)
                .and_then(|state| Some((state.provider, state.subject?, state.sid)));
            let fits = |value: &String| value.len() <= HttpSession::SSO_COLUMN_MAX_LENGTH;
            match sso {
                Some((provider, sub, sid)) => (
                    Some(provider).filter(fits),
                    Some(sub).filter(fits),
                    sid.filter(fits),
                ),
                None => (None, None, None),
            }
        };

        let model = HttpSession::ActiveModel {
            id: Set(session_id.to_owned()),
            expires: Set(expires.map(|d| now + d)),
            data: Set(data),
            updated: Set(now),
            user_session_id: Set(user_session_id),
            // extracted from state to be indexable
            sso_provider: Set(sso_provider),
            sso_subject: Set(sso_subject),
            sso_sid: Set(sso_sid),
        };
        let transaction = begin_write(&self.db).await.map_err(InternalServerError)?;

        if let Some(id) = user_session_id {
            let parent = UserSession::lock_for_update(&transaction, id)
                .await
                .map_err(InternalServerError)?;
            if parent.is_none_or(|parent| parent.ended.is_some()) {
                transaction.commit().await.map_err(InternalServerError)?;
                return Ok(());
            }
        }

        if self.was_loaded(session_id) {
            // This id was served from storage, so its row existed; one that is
            // gone now was explicitly removed or rotated. Updating only
            // prevents a concurrent stale request from recreating the old
            // cookie id after the replacement has been authenticated.
            HttpSession::Entity::update_many()
                .set(model)
                .filter(HttpSession::Column::Id.eq(session_id))
                .exec(&transaction)
                .await
                .map_err(InternalServerError)?;
        } else {
            // `exec_without_returning` avoids the last-insert-id path, which
            // MySQL upserts of a non-auto-increment PK misbehave on.
            HttpSession::Entity::insert(model)
                .on_conflict(
                    OnConflict::column(HttpSession::Column::Id)
                        .update_columns([
                            HttpSession::Column::Expires,
                            HttpSession::Column::Data,
                            HttpSession::Column::Updated,
                            HttpSession::Column::UserSessionId,
                            HttpSession::Column::SsoProvider,
                            HttpSession::Column::SsoSubject,
                            HttpSession::Column::SsoSid,
                        ])
                        .to_owned(),
                )
                .exec_without_returning(&transaction)
                .await
                .map_err(InternalServerError)?;
        }
        transaction.commit().await.map_err(InternalServerError)?;
        Ok(())
    }

    /// Remove a session by session id. Idempotent: removing an absent id is Ok.
    async fn remove_session<'a>(&'a self, session_id: &'a str) -> poem::Result<()> {
        self.remove_stored_row(session_id, None)
            .await
            .map_err(InternalServerError)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use poem::endpoint::make;
    use poem::http::header;
    use poem::{Endpoint, EndpointExt, Request};
    use sea_orm::Database;
    use tokio::sync::Barrier;
    use uuid::Uuid;
    use warpgate_common::UserId;

    use super::*;

    async fn storage() -> SharedSessionStorage {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        SharedSessionStorage::new(db)
    }

    fn entries(auth: &str) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("auth".to_string(), Value::from(auth));
        m
    }

    fn expired_row(id: &str) -> HttpSession::ActiveModel {
        let past = OffsetDateTime::now_utc() - Duration::from_secs(60);
        HttpSession::ActiveModel {
            id: Set(id.to_string()),
            expires: Set(Some(past)),
            data: Set("{}".to_string()),
            updated: Set(past),
            user_session_id: Set(None),
            ..Default::default()
        }
    }

    async fn insert_user_session(storage: &SharedSessionStorage) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::Entity::insert(UserSession::ActiveModel {
            id: Set(id),
            username: Set(Some("alice".into())),
            user_id: Set(Some(UserId(Uuid::new_v4()))),
            remote_address: Set("127.0.0.1:443".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        })
        .exec(&storage.db)
        .await
        .unwrap();
        id
    }

    fn entries_for_user_session(id: UserSessionId) -> BTreeMap<String, Value> {
        let mut data = entries("a");
        data.insert(
            SESSION_ID_SESSION_KEY.into(),
            serde_json::to_value(id).unwrap(),
        );
        data
    }

    #[tokio::test]
    async fn load_absent_is_none() {
        let s = storage().await;
        assert!(s.load_session("nope").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn roundtrip_returns_entries_verbatim() {
        let s = storage().await;
        s.update_session("id1", &entries("stamp"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        let loaded = s.load_session("id1").await.unwrap().unwrap();
        assert_eq!(loaded, entries("stamp"));
    }

    #[tokio::test]
    async fn update_upserts() {
        let s = storage().await;
        s.update_session("id1", &entries("a"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        s.update_session("id1", &entries("b"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        let loaded = s.load_session("id1").await.unwrap().unwrap();
        assert_eq!(loaded.get("auth"), Some(&Value::from("b")));
    }

    #[tokio::test]
    async fn adopt_stored_replaces_the_local_copy() {
        let s = storage().await;
        s.update_session("id1", &entries("peer"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        // What a forwarding node still holds: the copy it loaded before the hop.
        let session = Session::default();
        session.set("auth", "stale");
        session.set("dropped_by_peer", true);

        s.adopt_stored(Some("id1".into()), &session).await.unwrap();

        assert_eq!(session.get::<String>("auth").as_deref(), Some("peer"));
        assert_eq!(session.get::<bool>("dropped_by_peer"), None);
    }

    #[tokio::test]
    async fn adopt_stored_purges_a_session_the_peer_removed() {
        let s = storage().await;
        let session = Session::default();

        s.adopt_stored(Some("id1".into()), &session).await.unwrap();

        assert_eq!(session.status(), poem::session::SessionStatus::Purged);
    }

    #[tokio::test]
    async fn remove_is_idempotent() {
        let s = storage().await;
        s.update_session("id1", &entries("a"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        s.remove_session("id1").await.unwrap();
        assert!(s.load_session("id1").await.unwrap().is_none());
        // Removing an already-absent id is not an error.
        s.remove_session("id1").await.unwrap();
    }

    #[tokio::test]
    async fn removing_http_session_ends_its_user_session() {
        let s = storage().await;
        let id = insert_user_session(&s).await;
        let data = entries_for_user_session(id);
        s.update_session("id1", &data, Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        s.remove_session("id1").await.unwrap();

        assert!(
            UserSession::Entity::find_by_id(id)
                .one(&s.db)
                .await
                .unwrap()
                .unwrap()
                .ended
                .is_some()
        );
    }

    #[tokio::test]
    async fn removing_one_backing_keeps_a_still_backed_user_session_open() {
        let s = storage().await;
        let id = insert_user_session(&s).await;
        let data = entries_for_user_session(id);
        s.update_session("id1", &data, Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        s.update_session("id2", &data, Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        s.remove_session("id1").await.unwrap();

        assert!(s.load_session("id2").await.unwrap().is_some());
        assert!(
            UserSession::Entity::find_by_id(id)
                .one(&s.db)
                .await
                .unwrap()
                .unwrap()
                .ended
                .is_none()
        );
    }

    #[tokio::test]
    async fn rotation_cannot_be_undone_by_a_stale_loaded_request() {
        let s = storage().await;
        let id = insert_user_session(&s).await;
        let data = entries_for_user_session(id);
        s.update_session("id1", &data, Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        let stale = s.load_session("id1").await.unwrap().unwrap();

        assert!(
            s.rotate_session("id1", "id2", &data, Some(Duration::from_secs(3600)))
                .await
                .unwrap()
        );

        s.update_session("id1", &stale, Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        assert!(s.load_session("id1").await.unwrap().is_none());
        assert!(s.load_session("id2").await.unwrap().is_some());
        assert!(
            UserSession::Entity::find_by_id(id)
                .one(&s.db)
                .await
                .unwrap()
                .unwrap()
                .ended
                .is_none()
        );
    }

    #[tokio::test]
    async fn concurrent_rotation_has_exactly_one_winner_across_storage_instances() {
        let s = storage().await;
        let id = insert_user_session(&s).await;
        let data = entries_for_user_session(id);
        s.update_session("shared", &data, Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        // Both requests have already loaded the same cookie, and use distinct
        // storage instances as separate Warpgate nodes would.
        let first = s.load_session("shared").await.unwrap().unwrap();
        let second = s.load_session("shared").await.unwrap().unwrap();
        let peer = SharedSessionStorage::new(s.db.clone());
        let expires = Some(Duration::from_secs(3600));
        let (first_won, second_won) = tokio::join!(
            s.rotate_session("shared", "replacement-1", &first, expires),
            peer.rotate_session("shared", "replacement-2", &second, expires),
        );
        let first_won = first_won.unwrap();
        let second_won = second_won.unwrap();

        assert!(s.load_session("shared").await.unwrap().is_none());
        assert_ne!(first_won, second_won);
        assert_eq!(
            s.load_session("replacement-1").await.unwrap().is_some(),
            first_won
        );
        assert_eq!(
            s.load_session("replacement-2").await.unwrap().is_some(),
            second_won
        );
    }

    #[tokio::test]
    async fn server_session_concurrent_rotation_emits_one_accepted_replacement_cookie() {
        let s = storage().await;
        s.update_session(
            "shared",
            &entries("authenticated"),
            Some(Duration::from_secs(3600)),
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let endpoint_barrier = barrier.clone();
        let app = make(move |req: Request| {
            let barrier = endpoint_barrier.clone();
            async move {
                let session = req.extensions().get::<Session>().unwrap().clone();
                if req.uri().path() == "/rotate" {
                    // Reaching this barrier proves the middleware loaded the same
                    // backing row for both requests before either can renew it.
                    barrier.wait().await;
                    session.renew();
                    "rotated".to_string()
                } else {
                    session.get::<String>("auth").unwrap_or_default()
                }
            }
        })
        .with(SharedServerSession::new(
            crate::common::session_cookie_config().max_age(Duration::from_secs(3600)),
            s.clone(),
            Some(Duration::from_secs(3600)),
        ));

        let rotating_request = || {
            Request::builder()
                .uri("/rotate".parse().unwrap())
                .header(
                    header::COOKIE,
                    format!("{}=shared", crate::common::SESSION_COOKIE_NAME),
                )
                .finish()
        };
        let (first, second) = tokio::join!(
            app.call(rotating_request()),
            app.call(rotating_request()),
        );
        let first = first.unwrap();
        let second = second.unwrap();

        let replacement_cookie = |response: &poem::Response| {
            response
                .headers()
                .get(header::SET_COOKIE)
                .map(|value| {
                    value
                        .to_str()
                        .unwrap()
                        .split(';')
                        .next()
                        .unwrap()
                        .to_string()
                })
        };
        let first_cookie = replacement_cookie(&first);
        let second_cookie = replacement_cookie(&second);
        assert_ne!(first_cookie.is_some(), second_cookie.is_some());
        let winner_cookie = first_cookie.or(second_cookie).unwrap();

        let response = app
            .call(
                Request::builder()
                    .uri("/accepted".parse().unwrap())
                    .header(header::COOKIE, winner_cookie)
                    .finish(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.into_body().into_string().await.unwrap(),
            "authenticated"
        );

        let response = app
            .call(
                Request::builder()
                    .uri("/accepted".parse().unwrap())
                    .header(
                        header::COOKIE,
                        format!("{}=shared", crate::common::SESSION_COOKIE_NAME),
                    )
                    .finish(),
            )
            .await
            .unwrap();
        assert_eq!(response.into_body().into_string().await.unwrap(), "");
    }

    #[tokio::test]
    async fn server_session_unknown_cookie_renew_and_purge_behave_cleanly() {
        let s = storage().await;
        let app = make(|req: Request| async move {
            let session = req.extensions().get::<Session>().unwrap().clone();
            match req.uri().path() {
                "/login" => {
                    session.set("auth", "fresh");
                    session.renew();
                    "logged_in".to_string()
                }
                "/logout" => {
                    session.purge();
                    "logged_out".to_string()
                }
                _ => session.get::<String>("auth").unwrap_or_default(),
            }
        })
        .with(SharedServerSession::new(
            crate::common::session_cookie_config().max_age(Duration::from_secs(3600)),
            s.clone(),
            Some(Duration::from_secs(3600)),
        ));

        // Unknown cookie + renew creates a fresh backing row and emits a new cookie.
        let login_resp = app
            .call(
                Request::builder()
                    .uri("/login".parse().unwrap())
                    .header(
                        header::COOKIE,
                        format!("{}=unknown-id", crate::common::SESSION_COOKIE_NAME),
                    )
                    .finish(),
            )
            .await
            .unwrap();
        let new_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert!(!new_cookie.ends_with("=unknown-id"));
        assert!(!new_cookie.ends_with('='));

        // New cookie is accepted.
        let check = app
            .call(
                Request::builder()
                    .uri("/check".parse().unwrap())
                    .header(header::COOKIE, &new_cookie)
                    .finish(),
            )
            .await
            .unwrap();
        assert_eq!(check.into_body().into_string().await.unwrap(), "fresh");

        // Logout (purge) removes the backing row and clears the cookie.
        let logout = app
            .call(
                Request::builder()
                    .uri("/logout".parse().unwrap())
                    .header(header::COOKIE, &new_cookie)
                    .finish(),
            )
            .await
            .unwrap();
        let clear_cookie = logout
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(clear_cookie.starts_with(&format!("{}=;", crate::common::SESSION_COOKIE_NAME)));

        // Old cookie is no longer accepted.
        let after_logout = app
            .call(
                Request::builder()
                    .uri("/check".parse().unwrap())
                    .header(header::COOKIE, &new_cookie)
                    .finish(),
            )
            .await
            .unwrap();
        assert_eq!(after_logout.into_body().into_string().await.unwrap(), "");
    }

    #[tokio::test]
    async fn a_loaded_rows_removal_survives_its_write_back() {
        let s = storage().await;
        s.update_session("id1", &entries("a"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        let held = s.load_session("id1").await.unwrap().unwrap();

        s.remove_session("id1").await.unwrap();
        // The write-back of a request that loaded the row before its removal.
        s.update_session("id1", &held, Some(Duration::from_secs(3600)))
            .await
            .unwrap();

        assert!(s.load_session("id1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_row_refused_on_read() {
        let s = storage().await;
        HttpSession::Entity::insert(expired_row("old"))
            .exec(&s.db)
            .await
            .unwrap();
        // Load-time check refuses it even before a GC sweep runs.
        assert!(s.load_session("old").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn gc_sweeps_expired() {
        let s = storage().await;
        HttpSession::Entity::insert(expired_row("old"))
            .exec(&s.db)
            .await
            .unwrap();
        s.update_session("live", &entries("a"), Some(Duration::from_secs(3600)))
            .await
            .unwrap();
        s.gc(Duration::from_secs(86400)).await.unwrap();
        assert!(
            HttpSession::Entity::find_by_id("old".to_string())
                .one(&s.db)
                .await
                .unwrap()
                .is_none()
        );
        assert!(s.load_session("live").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn gc_age_fallback_sweeps_stale_null_expires() {
        let s = storage().await;
        let stale = OffsetDateTime::now_utc() - Duration::from_secs(3600);
        let null_row = |id: &str, updated| HttpSession::ActiveModel {
            id: Set(id.to_string()),
            expires: Set(None),
            data: Set("{}".to_string()),
            updated: Set(updated),
            user_session_id: Set(None),
            ..Default::default()
        };
        HttpSession::Entity::insert(null_row("stale", stale))
            .exec(&s.db)
            .await
            .unwrap();
        HttpSession::Entity::insert(null_row("fresh", OffsetDateTime::now_utc()))
            .exec(&s.db)
            .await
            .unwrap();

        s.gc(Duration::from_secs(1800)).await.unwrap();

        // Untouched longer than the cap → reaped even with null expiry.
        assert!(s.load_session("stale").await.unwrap().is_none());
        // Recently written → kept.
        assert!(s.load_session("fresh").await.unwrap().is_some());
    }
}
