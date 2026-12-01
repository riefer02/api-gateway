use super::*;
use crate::auth::AccountStatus;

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

        // A recreated id may still have a suspended status cached from its
        // previous life. Clear it locally and tell the other replicas.
        notify_account_change(&mut transaction, &format!("tenant:{id}")).await?;
        self.store
            .invalidate_account(Some(id), None);

        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;

        self.store
            .invalidate_account(Some(id), None);

        Ok(())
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

        // A recreated id may still have a suspended status cached from its
        // previous life. Clear it locally and tell the other replicas.
        notify_account_change(&mut transaction, &format!("client:{id}")).await?;
        self.store
            .invalidate_account(None, Some(id));

        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;

        self.store
            .invalidate_account(None, Some(id));

        Ok(())
    }

    pub(crate) async fn delete_tenant(&self, actor: &Actor, id: &str) -> Result<(), AdminError> {
        self.delete_account_row(
            actor,
            "tenant",
            "tenant.delete",
            id,
            "DELETE FROM tenants WHERE id = $1",
            Some(id),
            None,
        )
        .await
    }

    pub(crate) async fn delete_client(&self, actor: &Actor, id: &str) -> Result<(), AdminError> {
        self.delete_account_row(
            actor,
            "client",
            "client.delete",
            id,
            "DELETE FROM clients WHERE id = $1",
            None,
            Some(id),
        )
        .await
    }

    /// A tenant/client delete also has to invalidate the status cache. Without
    /// this, a status cached before the delete outlives the row, and a
    /// recreated id can be denied (or a suspended one re-admitted) until the
    /// TTL. The notification is transactional with the delete.
    #[allow(clippy::too_many_arguments)] // One delete shape, kept explicit.
    async fn delete_account_row(
        &self,
        actor: &Actor,
        entity: &'static str,
        action: &'static str,
        id: &str,
        statement: &'static str,
        tenant_id: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<(), AdminError> {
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

        let payload = match (tenant_id, client_id) {
            (Some(tenant), _) => format!("tenant:{tenant}"),
            (_, Some(client)) => format!("client:{client}"),
            _ => {
                return Err(AdminError::Invalid(
                    "account delete requires a tenant or client".to_owned(),
                ));
            }
        };

        notify_account_change(&mut transaction, &payload).await?;
        self.store
            .invalidate_account(tenant_id, client_id);

        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;

        self.store
            .invalidate_account(tenant_id, client_id);

        Ok(())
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

        notify_account_change(&mut transaction, &format!("tenant:{id}")).await?;

        // Clear before the commit so no stale entry survives the write, then
        // clear again after it: a concurrent lookup can read the pre-commit
        // row and repopulate the cache between the first clear and the commit.
        self.store
            .invalidate_account(Some(id), None);

        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;

        self.store
            .invalidate_account(Some(id), None);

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

        notify_account_change(&mut transaction, &format!("client:{id}")).await?;

        // Clear before the commit so no stale entry survives the write, then
        // clear again after it: a concurrent lookup can read the pre-commit
        // row and repopulate the cache between the first clear and the commit.
        self.store
            .invalidate_account(None, Some(id));

        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;

        self.store
            .invalidate_account(None, Some(id));

        Ok(summary)
    }
}

/// The status change and the cross-replica cache invalidation commit together,
/// so a crash cannot leave other replicas serving the old status until TTL.
/// A forged payload can only cause a re-read, never a denial.
async fn notify_account_change(
    transaction: &mut sqlx::PgConnection,
    account: &str,
) -> Result<(), AdminError> {
    // pg_notify caps the payload at 8 kB. A pathological id falls back to the
    // wildcard so the status change still commits and every cache is cleared.
    let payload = if account.len() <= 7_900 { account } else { "*" };

    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(crate::auth::cache::REVOCATION_CHANNEL)
        .bind(payload)
        .execute(&mut *transaction)
        .await
        .map_err(AdminError::Store)?;

    Ok(())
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
