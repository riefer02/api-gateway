use super::*;
use crate::auth::AccountStatus;

enum AccountKind {
    Tenant,
    Client,
}

impl AccountKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Client => "client",
        }
    }
}

impl AdminService {
    pub(crate) async fn create_tenant(&self, actor: &Actor, id: &str) -> Result<(), AdminError> {
        validate_id("tenant", id)?;

        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;

        sqlx::query("INSERT INTO tenants (id, status) VALUES ($1, 'active')")
            .bind(id)
            .execute(&mut *transaction)
            .await
            .map_err(|error| conflict_or_store(error, "tenant", id))?;

        audit::insert(
            &mut transaction,
            actor,
            "tenant.create",
            id,
            &serde_json::json!({}),
        )
        .await
        .map_err(AdminError::Store)?;

        self.commit_account_change(transaction, AccountKind::Tenant, id)
            .await
    }

    pub(crate) async fn create_client(
        &self,
        actor: &Actor,
        id: &str,
        tenant_id: &str,
    ) -> Result<(), AdminError> {
        validate_id("client", id)?;
        validate_id("tenant", tenant_id)?;

        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;

        sqlx::query("INSERT INTO clients (id, tenant_id, status) VALUES ($1, $2, 'active')")
            .bind(id)
            .bind(tenant_id)
            .execute(&mut *transaction)
            .await
            .map_err(|error| {
                if is_reference_violation(&error) {
                    AdminError::NotFound {
                        entity: "tenant",
                        id: tenant_id.to_owned(),
                    }
                } else {
                    conflict_or_store(error, "client", id)
                }
            })?;

        audit::insert(
            &mut transaction,
            actor,
            "client.create",
            id,
            &serde_json::json!({ "tenant_id": tenant_id }),
        )
        .await
        .map_err(AdminError::Store)?;

        self.commit_account_change(transaction, AccountKind::Client, id)
            .await
    }

    pub(crate) async fn delete_tenant(&self, actor: &Actor, id: &str) -> Result<(), AdminError> {
        self.delete_account_row(
            actor,
            AccountKind::Tenant,
            "tenant.delete",
            id,
            "DELETE FROM tenants WHERE id = $1",
        )
        .await
    }

    pub(crate) async fn delete_client(&self, actor: &Actor, id: &str) -> Result<(), AdminError> {
        self.delete_account_row(
            actor,
            AccountKind::Client,
            "client.delete",
            id,
            "DELETE FROM clients WHERE id = $1",
        )
        .await
    }

    /// A tenant/client delete also has to invalidate the status cache. Without
    /// this, a status cached before the delete outlives the row, and a
    /// recreated id can be denied (or a suspended one re-admitted) until the
    /// TTL. The notification is transactional with the delete.
    async fn delete_account_row(
        &self,
        actor: &Actor,
        kind: AccountKind,
        action: &'static str,
        id: &str,
        statement: &'static str,
    ) -> Result<(), AdminError> {
        let entity = kind.as_str();
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;

        let result = sqlx::query(statement)
            .bind(id)
            .execute(&mut *transaction)
            .await
            .map_err(|error| {
                if is_reference_violation(&error) {
                    AdminError::Conflict {
                        message: format!(
                            "{entity} `{id}` is still referenced and cannot be deleted"
                        ),
                    }
                } else {
                    AdminError::Store(error)
                }
            })?;

        if result.rows_affected() == 0 {
            return Err(AdminError::NotFound {
                entity,
                id: id.to_owned(),
            });
        }

        audit::insert(&mut transaction, actor, action, id, &serde_json::json!({}))
            .await
            .map_err(AdminError::Store)?;

        self.commit_account_change(transaction, kind, id)
            .await
    }

    pub(crate) async fn list_tenants(
        &self,
        page: PageRequest,
    ) -> Result<Page<TenantSummary>, AdminError> {
        let after = match page.cursor() {
            Some(cursor) => Some(decode_cursor(CursorKind::Tenants, cursor, 1)?.remove(0)),
            None => None,
        };

        let rows = sqlx::query(
            "SELECT id, status FROM tenants
             WHERE ($1::text IS NULL OR id > $1)
             ORDER BY id
             LIMIT $2",
        )
        .bind(after.as_deref())
        .bind(i64::from(page.limit.saturating_add(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(AdminError::Store)?;

        let entries = rows
            .into_iter()
            .map(|row| {
                let summary = TenantSummary {
                    id: row
                        .try_get("id")
                        .map_err(AdminError::Store)?,
                    status: row
                        .try_get("status")
                        .map_err(AdminError::Store)?,
                };
                let cursor = encode_cursor(CursorKind::Tenants, &[summary.id.as_str()]);

                Ok((summary, cursor))
            })
            .collect::<Result<Vec<_>, AdminError>>()?;

        Ok(finish_page(entries, page.limit))
    }

    pub(crate) async fn list_clients(
        &self,
        tenant_id: Option<&str>,
        page: PageRequest,
    ) -> Result<Page<ClientSummary>, AdminError> {
        let after = match page.cursor() {
            Some(cursor) => Some(decode_cursor(CursorKind::Clients, cursor, 1)?.remove(0)),
            None => None,
        };

        let rows = sqlx::query(
            "SELECT id, tenant_id, status FROM clients
             WHERE ($1::text IS NULL OR tenant_id = $1)
               AND ($2::text IS NULL OR id > $2)
             ORDER BY id
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(after.as_deref())
        .bind(i64::from(page.limit.saturating_add(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(AdminError::Store)?;

        let entries = rows
            .into_iter()
            .map(|row| {
                let summary = ClientSummary {
                    id: row
                        .try_get("id")
                        .map_err(AdminError::Store)?,
                    tenant_id: row
                        .try_get("tenant_id")
                        .map_err(AdminError::Store)?,
                    status: row
                        .try_get("status")
                        .map_err(AdminError::Store)?,
                };
                let cursor = encode_cursor(CursorKind::Clients, &[summary.id.as_str()]);

                Ok((summary, cursor))
            })
            .collect::<Result<Vec<_>, AdminError>>()?;

        Ok(finish_page(entries, page.limit))
    }

    pub(crate) async fn get_tenant(&self, id: &str) -> Result<TenantSummary, AdminError> {
        let row = sqlx::query("SELECT id, status FROM tenants WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(AdminError::Store)?
            .ok_or_else(|| AdminError::NotFound {
                entity: "tenant",
                id: id.to_owned(),
            })?;

        Ok(TenantSummary {
            id: row
                .try_get("id")
                .map_err(AdminError::Store)?,
            status: row
                .try_get("status")
                .map_err(AdminError::Store)?,
        })
    }

    pub(crate) async fn get_client(&self, id: &str) -> Result<ClientSummary, AdminError> {
        let row = sqlx::query("SELECT id, tenant_id, status FROM clients WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(AdminError::Store)?
            .ok_or_else(|| AdminError::NotFound {
                entity: "client",
                id: id.to_owned(),
            })?;

        Ok(ClientSummary {
            id: row
                .try_get("id")
                .map_err(AdminError::Store)?,
            tenant_id: row
                .try_get("tenant_id")
                .map_err(AdminError::Store)?,
            status: row
                .try_get("status")
                .map_err(AdminError::Store)?,
        })
    }

    pub(crate) async fn set_tenant_status(
        &self,
        actor: &Actor,
        id: &str,
        status: AccountStatus,
    ) -> Result<TenantSummary, AdminError> {
        validate_id("tenant", id)?;

        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;

        let row = sqlx::query(
            "UPDATE tenants SET status = $2 WHERE id = $1
             RETURNING id, status",
        )
        .bind(id)
        .bind(status.as_str())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(AdminError::Store)?
        .ok_or_else(|| AdminError::NotFound {
            entity: "tenant",
            id: id.to_owned(),
        })?;

        let summary = TenantSummary {
            id: row
                .try_get("id")
                .map_err(AdminError::Store)?,
            status: row
                .try_get("status")
                .map_err(AdminError::Store)?,
        };

        audit::insert(
            &mut transaction,
            actor,
            "tenant.status",
            id,
            &serde_json::json!({ "status": status.as_str() }),
        )
        .await
        .map_err(AdminError::Store)?;

        self.commit_account_change(transaction, AccountKind::Tenant, id)
            .await?;

        Ok(summary)
    }

    pub(crate) async fn set_client_status(
        &self,
        actor: &Actor,
        id: &str,
        status: AccountStatus,
    ) -> Result<ClientSummary, AdminError> {
        validate_id("client", id)?;

        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;

        let row = sqlx::query(
            "UPDATE clients SET status = $2 WHERE id = $1
             RETURNING id, tenant_id, status",
        )
        .bind(id)
        .bind(status.as_str())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(AdminError::Store)?
        .ok_or_else(|| AdminError::NotFound {
            entity: "client",
            id: id.to_owned(),
        })?;

        let summary = ClientSummary {
            id: row
                .try_get("id")
                .map_err(AdminError::Store)?,
            tenant_id: row
                .try_get("tenant_id")
                .map_err(AdminError::Store)?,
            status: row
                .try_get("status")
                .map_err(AdminError::Store)?,
        };

        audit::insert(
            &mut transaction,
            actor,
            "client.status",
            id,
            &serde_json::json!({ "status": status.as_str() }),
        )
        .await
        .map_err(AdminError::Store)?;

        self.commit_account_change(transaction, AccountKind::Client, id)
            .await?;

        Ok(summary)
    }

    async fn commit_account_change(
        &self,
        mut transaction: sqlx::Transaction<'_, sqlx::Postgres>,
        kind: AccountKind,
        id: &str,
    ) -> Result<(), AdminError> {
        // The notification commits with the mutation. An oversized id falls
        // back to the wildcard so the change still reaches every replica.
        let account = format!("{}:{id}", kind.as_str());
        let payload = if account.len() <= 7_900 {
            account.as_str()
        } else {
            "*"
        };
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(crate::auth::cache::REVOCATION_CHANNEL)
            .bind(payload)
            .execute(&mut *transaction)
            .await
            .map_err(AdminError::Store)?;

        let (tenant_id, client_id) = match kind {
            AccountKind::Tenant => (Some(id), None),
            AccountKind::Client => (None, Some(id)),
        };
        self.store
            .invalidate_account(tenant_id, client_id);
        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;
        // A concurrent lookup may have repopulated the cache with the old row.
        self.store
            .invalidate_account(tenant_id, client_id);
        Ok(())
    }
}

fn conflict_or_store(error: sqlx::Error, entity: &'static str, id: &str) -> AdminError {
    if is_unique_violation(&error) {
        AdminError::Conflict {
            message: format!("{entity} `{id}` already exists"),
        }
    } else {
        AdminError::Store(error)
    }
}
