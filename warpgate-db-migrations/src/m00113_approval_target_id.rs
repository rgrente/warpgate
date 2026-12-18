use sea_orm_migration::prelude::*;

use crate::m00086_jit_session_approval::session_approval_request;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(session_approval_request::Entity)
                    .add_column(ColumnDef::new(Alias::new("target_id")).uuid().to_owned())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(session_approval_request::Entity)
                    .drop_column(Alias::new("target_id"))
                    .to_owned(),
            )
            .await
    }
}
