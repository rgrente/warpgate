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
                        .table(Alias::new("targets"))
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
                        .table(Alias::new("targets"))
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
    use uuid::Uuid;
    use warpgate_common::{TargetId, TargetOptions, TargetRemoteBrowserOptions};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Target::{self, TargetKind};

    use crate::Migrator;

    #[tokio::test]
    async fn remote_browser_target_kind_roundtrips() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00113_remote_browser_target_kind").await;
        Migrator::up(&db, Some(1)).await.unwrap();

        let id = TargetId(Uuid::new_v4());
        let options = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://app.example.com".into(),
            ..Default::default()
        });
        let model = Target::ActiveModel {
            id: Set(id),
            name: Set("rbi-app".into()),
            description: Set(String::new()),
            kind: Set(TargetKind::RemoteBrowser),
            options: Set(serde_json::to_value(&options).unwrap()),
            ..Default::default()
        };
        model.insert(&db).await.unwrap();

        let loaded = Target::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.kind, TargetKind::RemoteBrowser);

        Migrator::down(&db, Some(1)).await.unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();
    }
}
