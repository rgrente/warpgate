use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        if backend != DbBackend::Sqlite {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new("recordings"))
                        .modify_column(
                            ColumnDef::new(Alias::new("kind"))
                                .string_len(32)
                                .not_null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        if backend != DbBackend::Sqlite {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new("recordings"))
                        .modify_column(
                            ColumnDef::new(Alias::new("kind"))
                                .string_len(16)
                                .not_null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ActiveModelTrait, Database, EntityTrait, Set};
    use sea_orm_migration::MigratorTrait;
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{TargetId, TargetSessionId, UserSessionId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Recording::{self, RecordingKind};
    use warpgate_db_entities::TargetSession;

    use crate::Migrator;

    #[tokio::test]
    async fn remote_browser_recording_kind_roundtrips() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00116_remote_browser_recording_kind").await;
        Migrator::up(&db, Some(1)).await.unwrap();

        let session_id = TargetSessionId(Uuid::new_v4());
        TargetSession::ActiveModel {
            id: Set(session_id),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(TargetId(Uuid::new_v4())),
            started: Set(OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();

        let id = Uuid::new_v4();
        let model = Recording::ActiveModel {
            id: Set(id),
            name: Set("rbi-recording".into()),
            started: Set(OffsetDateTime::now_utc()),
            session_id: Set(session_id),
            kind: Set(RecordingKind::RemoteBrowser),
            metadata: Set(r#"{"type":"remote_browser"}"#.into()),
            generation: Set(4),
            ..Default::default()
        };
        model.insert(&db).await.unwrap();

        let loaded = Recording::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.kind, RecordingKind::RemoteBrowser);

        Migrator::down(&db, Some(1)).await.unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();
    }
}
