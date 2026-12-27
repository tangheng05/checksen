use std::sync::Arc;

use checksen::alerts::{self, Problem};
use checksen::analyzers::llm::backup::{RESERVED, Spending};
use chrono::{Datelike, NaiveDate, Utc};
use futures::future::BoxFuture;

use crate::guard::Guard;
use crate::store::Store;

/// Five dollars, in millionths.
const LIMIT_PER_MONTH: i64 = 5_000_000;

/// The paid backup AI's money, counted in the database so a restart doesn't start over.
pub struct Monthly {
    pub store: Arc<Store>,
    pub guard: Arc<Guard>,
}

impl Spending for Monthly {
    /// No call is made when the database can't say that there is money left.
    fn reserve(&self) -> BoxFuture<'_, Option<NaiveDate>> {
        Box::pin(async {
            if !self.guard.allow_backup_call() {
                return None;
            }
            let month = Utc::now().date_naive().with_day(1)?;
            let reserved = self
                .store
                .reserve_spending(month, RESERVED, LIMIT_PER_MONTH);
            match reserved.await {
                Ok(true) => Some(month),
                Ok(false) => {
                    alerts::note(Problem::BackupMoney);
                    None
                }
                Err(error) => {
                    tracing::warn!(%error, "could not count the backup AI's cost");
                    None
                }
            }
        })
    }

    fn settle(&self, month: NaiveDate, cost: i64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let settled = self.store.settle_spending(month, cost - RESERVED);
            if let Err(error) = settled.await {
                tracing::warn!(%error, "could not correct the backup AI's cost");
            }
        })
    }
}
