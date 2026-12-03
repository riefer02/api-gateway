#[tokio::test]
async fn daily_quality_samples_the_complete_output_set_and_detects_silent_regression() {
    let Some(pool) = crate::testing::pg_pool().await else {
        return;
    };
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!("daily.sql"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}
