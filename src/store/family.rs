//! Who is told when `/guard` finds a scam for someone. Telegram IDs are encrypted here, and
//! nothing in this file may print one.

use std::fmt;

use anyhow::{Context as _, anyhow, ensure};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use checksen::verdict::family::Label;
use chrono::NaiveDate;
use hmac::Mac;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::PgConnection;

use super::Store;

pub const MAX_HELPERS: i64 = 3;
pub const MAX_PEOPLE: i64 = 5;
const OPEN_INVITES: i64 = 10;
const CODE_BYTES: usize = 16;

#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    pub id: i64,
    pub label: Label,
    pub helper: u64,
    pub protected: u64,
    pub guard_on: bool,
    /// The last day the guard was seen working.
    pub last_worked: Option<NaiveDate>,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    pub helper: u64,
    pub label: Label,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite").finish_non_exhaustive()
    }
}

/// An invite nobody has accepted yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// Its code's hash, which can cancel the invite but never open it.
    pub id: String,
    pub label: Label,
    /// Rounded up.
    pub hours_left: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Accepted {
    Linked(Link),
    Already,
    /// The helper opened their own invite.
    Own,
    /// Used, expired or made up.
    Gone,
    TooManyHelpers,
    TooManyPeople,
}

/// What someone in a link should hear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum News {
    /// The guard has been off for ten minutes.
    GuardOff,
    /// They accepted a day ago and never turned the guard on.
    NotOnYet,
    /// Once a month, who is told about them.
    Reminder,
}

impl News {
    pub const ALL: [Self; 3] = [Self::GuardOff, Self::NotOnYet, Self::Reminder];
}

#[derive(Clone, Copy)]
enum Role {
    Helper,
    Protected,
}

impl Role {
    fn purpose(self) -> &'static [u8] {
        match self {
            Self::Helper => b"family helper",
            Self::Protected => b"family protected",
        }
    }
}

macro_rules! columns {
    () => {
        "id, label, helper_sealed, protected_sealed, guard_on, last_worked"
    };
}

type Row = (i64, String, Vec<u8>, Vec<u8>, bool, Option<NaiveDate>);

impl Store {
    pub async fn purge_invites(&self) -> anyhow::Result<()> {
        self.timed(async {
            sqlx::query("DELETE FROM family_invites WHERE expires_at <= now()")
                .execute(&self.pool)
                .await?;
            Ok(())
        })
        .await
    }

    /// None when they already help as many people as they may.
    pub async fn create_invite(&self, helper: u64, label: Label) -> anyhow::Result<Option<String>> {
        let mut code = [0; CODE_BYTES];
        random(&mut code)?;
        let code = BASE64_URL_SAFE_NO_PAD.encode(code);
        let hash = self.family_hash(Role::Helper, helper);
        self.timed(async {
            if self.links_with(Role::Helper, &hash).await? >= MAX_PEOPLE {
                return Ok(None);
            }
            let mut tx = self.pool.begin().await?;
            sqlx::query("DELETE FROM family_invites WHERE expires_at <= now()")
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM family_invites WHERE code_hash IN (
                     SELECT code_hash FROM family_invites WHERE helper_hash = $1
                     ORDER BY expires_at DESC OFFSET $2)",
            )
            .bind(&hash)
            .bind(OPEN_INVITES - 1)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO family_invites (code_hash, helper_hash, helper_sealed, label)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(self.code_hash(&code))
            .bind(&hash)
            .bind(self.seal(Role::Helper, helper)?)
            .bind(label.as_str())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(Some(code))
        })
        .await
    }

    pub async fn invite(&self, code: &str) -> anyhow::Result<Option<Invite>> {
        self.timed(async {
            let found: Option<(Vec<u8>, String)> = sqlx::query_as(
                "SELECT helper_sealed, label FROM family_invites
                 WHERE code_hash = $1 AND expires_at > now()",
            )
            .bind(self.code_hash(code))
            .fetch_optional(&self.pool)
            .await?;
            found
                .map(|(helper, label)| {
                    Ok(Invite {
                        helper: self.open(Role::Helper, &helper)?,
                        label: Label::parse(&label).unwrap_or(Label::Other),
                    })
                })
                .transpose()
        })
        .await
    }

    /// Oldest first.
    pub async fn waiting_invites(&self, helper: u64) -> anyhow::Result<Vec<Waiting>> {
        self.timed(async {
            let rows: Vec<(Vec<u8>, String, i64)> = sqlx::query_as(
                "SELECT code_hash, label,
                        ceil(extract(epoch FROM expires_at - now()) / 3600)::bigint
                 FROM family_invites WHERE helper_hash = $1 AND expires_at > now()
                 ORDER BY expires_at",
            )
            .bind(self.family_hash(Role::Helper, helper))
            .fetch_all(&self.pool)
            .await?;
            let waiting = rows.into_iter().map(|(hash, label, hours_left)| Waiting {
                id: BASE64_URL_SAFE_NO_PAD.encode(hash),
                label: Label::parse(&label).unwrap_or(Label::Other),
                hours_left,
            });
            Ok(waiting.collect())
        })
        .await
    }

    /// False when it was accepted, cancelled or expired before, or isn't theirs.
    pub async fn cancel_invite(&self, helper: u64, id: &str) -> anyhow::Result<bool> {
        let Ok(hash) = BASE64_URL_SAFE_NO_PAD.decode(id) else {
            return Ok(false);
        };
        self.timed(async {
            let gone = sqlx::query(
                "DELETE FROM family_invites
                 WHERE code_hash = $1 AND helper_hash = $2 AND expires_at > now()",
            )
            .bind(hash)
            .bind(self.family_hash(Role::Helper, helper))
            .execute(&self.pool)
            .await?;
            Ok(gone.rows_affected() > 0)
        })
        .await
    }

    /// Uses the invite up only when it makes a link.
    pub async fn accept_invite(&self, code: &str, protected: u64) -> anyhow::Result<Accepted> {
        self.timed(async {
            let mut tx = self.pool.begin().await?;
            // Whoever comes second waits here, and then finds nothing.
            let invite: Option<(Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
                "SELECT helper_hash, helper_sealed, label FROM family_invites
                 WHERE code_hash = $1 AND expires_at > now() FOR UPDATE",
            )
            .bind(self.code_hash(code))
            .fetch_optional(&mut *tx)
            .await?;
            let Some((helper_hash, helper_sealed, label)) = invite else {
                return Ok(Accepted::Gone);
            };
            if self.family_hash(Role::Helper, protected) == helper_hash {
                return Ok(Accepted::Own);
            }
            let protected_hash = self.family_hash(Role::Protected, protected);
            // Different invites to the same people are taken one at a time, so the limits hold.
            let mut locks = [lock_key(&helper_hash), lock_key(&protected_hash)];
            locks.sort_unstable();
            for lock in locks {
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(lock)
                    .execute(&mut *tx)
                    .await?;
            }
            let (already, helpers, people): (bool, i64, i64) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM family_links
                                WHERE helper_hash = $1 AND protected_hash = $2),
                        (SELECT count(*) FROM family_links WHERE protected_hash = $2),
                        (SELECT count(*) FROM family_links WHERE helper_hash = $1)",
            )
            .bind(&helper_hash)
            .bind(&protected_hash)
            .fetch_one(&mut *tx)
            .await?;
            if already {
                return Ok(Accepted::Already);
            }
            if helpers >= MAX_HELPERS {
                return Ok(Accepted::TooManyHelpers);
            }
            if people >= MAX_PEOPLE {
                return Ok(Accepted::TooManyPeople);
            }
            let row: Row = sqlx::query_as(concat!(
                "INSERT INTO family_links
                     (helper_hash, protected_hash, helper_sealed, protected_sealed, label)
                 VALUES ($1, $2, $3, $4, $5) RETURNING ",
                columns!()
            ))
            .bind(&helper_hash)
            .bind(&protected_hash)
            .bind(&helper_sealed)
            .bind(self.seal(Role::Protected, protected)?)
            .bind(&label)
            .fetch_one(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM family_invites WHERE code_hash = $1")
                .bind(self.code_hash(code))
                .execute(&mut *tx)
                .await?;
            let link = self.link(row).context("could not read a new family link")?;
            tx.commit().await?;
            Ok(Accepted::Linked(link))
        })
        .await
    }

    /// Who is told about this person, first one first.
    pub async fn helpers_of(&self, protected: u64) -> anyhow::Result<Vec<Link>> {
        self.timed(async {
            let rows = sqlx::query_as(concat!(
                "SELECT ",
                columns!(),
                " FROM family_links WHERE protected_hash = $1 ORDER BY id"
            ))
            .bind(self.family_hash(Role::Protected, protected))
            .fetch_all(&self.pool)
            .await?;
            Ok(self.links(rows))
        })
        .await
    }

    /// Whom this person helps, first one first.
    pub async fn people_of(&self, helper: u64) -> anyhow::Result<Vec<Link>> {
        self.timed(async {
            let rows = sqlx::query_as(concat!(
                "SELECT ",
                columns!(),
                " FROM family_links WHERE helper_hash = $1 ORDER BY id"
            ))
            .bind(self.family_hash(Role::Helper, helper))
            .fetch_all(&self.pool)
            .await?;
            Ok(self.links(rows))
        })
        .await
    }

    /// None when it ended before, or `by` is neither of the two.
    pub async fn stop_link(&self, id: i64, by: u64) -> anyhow::Result<Option<Link>> {
        self.timed(async {
            let row = sqlx::query_as(concat!(
                "DELETE FROM family_links
                 WHERE id = $1 AND (helper_hash = $2 OR protected_hash = $3) RETURNING ",
                columns!()
            ))
            .bind(id)
            .bind(self.family_hash(Role::Helper, by))
            .bind(self.family_hash(Role::Protected, by))
            .fetch_optional(&self.pool)
            .await?;
            Ok(row.and_then(|row| self.link(row)))
        })
        .await
    }

    /// Ends everything someone is part of, like when they block the bot.
    pub async fn stop_all_with(&self, user: u64) -> anyhow::Result<Vec<Link>> {
        self.timed(async {
            let mut tx = self.pool.begin().await?;
            let links = self.remove_family(&mut tx, user).await?;
            tx.commit().await?;
            Ok(links)
        })
        .await
    }

    /// The next link after `after` with this news, and its number even if it can't be read. Asked
    /// for one at a time, so what changed while the others were told counts.
    pub async fn next_news(
        &self,
        news: News,
        after: i64,
    ) -> anyhow::Result<Option<(i64, Option<Link>)>> {
        let query = match news {
            News::GuardOff => concat!(
                "SELECT ",
                columns!(),
                " FROM family_links WHERE id > $1 AND told_on AND NOT guard_on
                     AND guard_off_at <= now() - interval '10 minutes'
                 ORDER BY id LIMIT 1"
            ),
            News::NotOnYet => concat!(
                "SELECT ",
                columns!(),
                " FROM family_links WHERE id > $1 AND nudged_at IS NULL AND last_worked IS NULL
                     AND since <= now() - interval '1 day'
                 ORDER BY id LIMIT 1"
            ),
            News::Reminder => concat!(
                "SELECT ",
                columns!(),
                " FROM family_links WHERE id > $1 AND reminded_at <= now() - interval '30 days'
                 ORDER BY id LIMIT 1"
            ),
        };
        self.timed(async {
            let row: Option<Row> = sqlx::query_as(query)
                .bind(after)
                .fetch_optional(&self.pool)
                .await?;
            Ok(row.map(|row| (row.0, self.link(row))))
        })
        .await
    }

    /// Notes that this news was told, so it isn't told again.
    pub async fn told_news(&self, news: News, link: i64) -> anyhow::Result<()> {
        let query = match news {
            // Even if it's back on by now, so they are told that next.
            News::GuardOff => "UPDATE family_links SET told_on = false WHERE id = $1",
            News::NotOnYet => "UPDATE family_links SET nudged_at = now() WHERE id = $1",
            News::Reminder => "UPDATE family_links SET reminded_at = now() WHERE id = $1",
        };
        self.timed(async {
            sqlx::query(query).bind(link).execute(&self.pool).await?;
            Ok(())
        })
        .await
    }

    /// Everyone in a link, whose language is kept for as long as they are.
    pub(super) async fn everyone_in_families(&self) -> anyhow::Result<Vec<u64>> {
        let rows: Vec<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT helper_sealed, protected_sealed FROM family_links")
                .fetch_all(&self.pool)
                .await?;
        let both = rows.iter().flat_map(|(helper, protected)| {
            [
                self.open(Role::Helper, helper),
                self.open(Role::Protected, protected),
            ]
        });
        Ok(both.flatten().collect())
    }

    /// Notes that someone's guard is on and worked today, or is off. Returns the links whose
    /// helpers don't know yet that it's on; that it's off is told later.
    pub async fn set_family_guard(&self, protected: u64, on: bool) -> anyhow::Result<Vec<Link>> {
        self.timed(async {
            let hash = self.family_hash(Role::Protected, protected);
            if !on {
                sqlx::query(
                    "UPDATE family_links SET guard_on = false, guard_off_at = now()
                     WHERE protected_hash = $1 AND guard_on",
                )
                .bind(hash)
                .execute(&self.pool)
                .await?;
                return Ok(Vec::new());
            }
            let mut tx = self.pool.begin().await?;
            sqlx::query(
                "UPDATE family_links SET guard_on = true, guard_off_at = NULL,
                     last_worked = (now() AT TIME ZONE 'Asia/Phnom_Penh')::date
                 WHERE protected_hash = $1",
            )
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
            let rows = sqlx::query_as(concat!(
                "UPDATE family_links SET told_on = true
                 WHERE protected_hash = $1 AND NOT told_on RETURNING ",
                columns!()
            ))
            .bind(&hash)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(self.links(rows))
        })
        .await
    }

    /// Invites go first: an accept under way finishes before that, so its link is found too.
    pub(super) async fn remove_family(
        &self,
        connection: &mut PgConnection,
        user: u64,
    ) -> anyhow::Result<Vec<Link>> {
        let helper = self.family_hash(Role::Helper, user);
        sqlx::query("DELETE FROM family_invites WHERE helper_hash = $1")
            .bind(&helper)
            .execute(&mut *connection)
            .await?;
        let rows = sqlx::query_as(concat!(
            "DELETE FROM family_links WHERE helper_hash = $1 OR protected_hash = $2 RETURNING ",
            columns!()
        ))
        .bind(&helper)
        .bind(self.family_hash(Role::Protected, user))
        .fetch_all(connection)
        .await?;
        Ok(self.links(rows))
    }

    async fn links_with(&self, role: Role, hash: &[u8]) -> anyhow::Result<i64> {
        let count = match role {
            Role::Helper => "SELECT count(*) FROM family_links WHERE helper_hash = $1",
            Role::Protected => "SELECT count(*) FROM family_links WHERE protected_hash = $1",
        };
        Ok(sqlx::query_scalar(count)
            .bind(hash)
            .fetch_one(&self.pool)
            .await?)
    }

    fn links(&self, rows: Vec<Row>) -> Vec<Link> {
        rows.into_iter().filter_map(|row| self.link(row)).collect()
    }

    /// None for one that can't be read, like after `HASH_SECRET` changed.
    fn link(&self, row: Row) -> Option<Link> {
        let (id, label, helper, protected, guard_on, last_worked) = row;
        let opened = self
            .open(Role::Helper, &helper)
            .and_then(|helper| Ok((helper, self.open(Role::Protected, &protected)?)));
        let Ok((helper, protected)) = opened else {
            tracing::warn!("a family link can't be read");
            return None;
        };
        Some(Link {
            id,
            label: Label::parse(&label).unwrap_or(Label::Other),
            helper,
            protected,
            guard_on,
            last_worked,
        })
    }

    fn family_hash(&self, role: Role, user: u64) -> Vec<u8> {
        let mac = self.mac(role.purpose(), &[&user.to_be_bytes()]);
        mac.finalize().into_bytes().to_vec()
    }

    fn code_hash(&self, code: &str) -> Vec<u8> {
        let mac = self.mac(b"family invite", &[code.as_bytes()]);
        mac.finalize().into_bytes().to_vec()
    }

    fn sealing_key(&self) -> anyhow::Result<LessSafeKey> {
        let key = self.mac(b"family key", &[]).finalize().into_bytes();
        let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| anyhow!("no sealing key"))?;
        Ok(LessSafeKey::new(key))
    }

    fn seal(&self, role: Role, user: u64) -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        random(&mut nonce)?;
        let mut sealed = user.to_be_bytes().to_vec();
        self.sealing_key()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(role.purpose()),
                &mut sealed,
            )
            .map_err(|_| anyhow!("could not seal an ID"))?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    fn open(&self, role: Role, sealed: &[u8]) -> anyhow::Result<u64> {
        ensure!(sealed.len() > NONCE_LEN, "a sealed ID is too short");
        let (nonce, sealed) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("bad nonce"))?;
        let mut sealed = sealed.to_vec();
        let opened = self
            .sealing_key()?
            .open_in_place(nonce, Aad::from(role.purpose()), &mut sealed)
            .map_err(|_| anyhow!("could not open a sealed ID"))?;
        let bytes: [u8; 8] = (&*opened).try_into().context("a sealed ID is odd")?;
        Ok(u64::from_be_bytes(bytes))
    }
}

fn random(bytes: &mut [u8]) -> anyhow::Result<()> {
    let filled = SystemRandom::new().fill(bytes);
    filled.map_err(|_| anyhow!("no random bytes"))
}

fn lock_key(hash: &[u8]) -> i64 {
    let mut first = [0; 8];
    first.copy_from_slice(&hash[..8]);
    i64::from_be_bytes(first)
}

#[cfg(test)]
impl Store {
    /// Makes someone's links look this much older.
    pub async fn age_family(&self, protected: u64, by: &str) {
        sqlx::query(
            "UPDATE family_links SET since = since - $2::text::interval,
                 guard_off_at = guard_off_at - $2::text::interval,
                 reminded_at = reminded_at - $2::text::interval
             WHERE protected_hash = $1",
        )
        .bind(self.family_hash(Role::Protected, protected))
        .bind(by)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use futures::future::join_all;

    use super::super::tests::{database, offline, unique_user};
    use super::*;

    async fn invited(store: &Store, helper: u64) -> String {
        let code = store.create_invite(helper, Label::Mum).await.unwrap();
        code.expect("room for another person")
    }

    async fn linked(store: &Store, helper: u64, protected: u64) -> Link {
        let code = invited(store, helper).await;
        match store.accept_invite(&code, protected).await.unwrap() {
            Accepted::Linked(link) => link,
            other => panic!("not linked: {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_invite_makes_one_link_and_then_is_gone() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let code = invited(&store, child).await;
        let shown = store.invite(&code).await.unwrap().unwrap();
        assert!(shown.helper == child && shown.label == Label::Mum);

        let Accepted::Linked(link) = store.accept_invite(&code, mum).await.unwrap() else {
            panic!("not linked");
        };
        assert!(link.helper == child && link.protected == mum && !link.guard_on);
        assert!(store.helpers_of(mum).await.unwrap() == [link.clone()]);
        assert!(store.people_of(child).await.unwrap() == [link]);
        assert!(store.people_of(mum).await.unwrap().is_empty());

        assert_eq!(store.invite(&code).await.unwrap(), None);
        let again = store.accept_invite(&code, mum + 1).await.unwrap();
        assert_eq!(again, Accepted::Gone);
        let second = invited(&store, child).await;
        let again = store.accept_invite(&second, mum).await.unwrap();
        assert_eq!(again, Accepted::Already);
    }

    #[tokio::test]
    async fn two_people_accepting_at_once_make_one_link() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        for round in 0..5 {
            let code = invited(&store, child + round).await;
            let accept = |who| store.accept_invite(&code, who);
            let both = join_all([accept(mum + round), accept(mum + 50 + round)]).await;
            let made: Vec<_> = both.into_iter().map(Result::unwrap).collect();
            let links = made.iter().filter(|one| matches!(one, Accepted::Linked(_)));
            assert_eq!(links.count(), 1, "{made:?}");
            assert!(made.contains(&Accepted::Gone), "{made:?}");
        }
    }

    #[tokio::test]
    async fn your_own_invite_stays_usable() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let code = invited(&store, child).await;
        let own = store.accept_invite(&code, child).await.unwrap();
        assert_eq!(own, Accepted::Own);
        let made = store.accept_invite(&code, mum).await.unwrap();
        assert!(matches!(made, Accepted::Linked(_)));
    }

    #[tokio::test]
    async fn an_old_or_made_up_invite_is_gone() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let code = invited(&store, child).await;
        sqlx::query("UPDATE family_invites SET expires_at = now() WHERE code_hash = $1")
            .bind(store.code_hash(&code))
            .execute(&store.pool)
            .await
            .unwrap();
        for code in [code.as_str(), "", "nonsense", "' OR 1=1 --", "ម៉ាក់"] {
            assert_eq!(store.invite(code).await.unwrap(), None);
            let made = store.accept_invite(code, mum).await.unwrap();
            assert_eq!(made, Accepted::Gone);
        }
        store.purge_invites().await.unwrap();
        let kept: i64 =
            sqlx::query_scalar("SELECT count(*) FROM family_invites WHERE code_hash = $1")
                .bind(store.code_hash(&code))
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(kept, 0);
    }

    #[tokio::test]
    async fn only_the_newest_invites_of_a_person_are_kept() {
        let Some(store) = database().await else {
            return;
        };
        let child = unique_user();
        let mut codes = Vec::new();
        for _ in 0..=OPEN_INVITES {
            codes.push(invited(&store, child).await);
        }
        assert_eq!(store.invite(&codes[0]).await.unwrap(), None);
        for code in &codes[1..] {
            assert!(store.invite(code).await.unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn an_invite_waits_until_it_is_accepted() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let code = invited(&store, child).await;
        store.create_invite(child, Label::Friend).await.unwrap();
        let waiting = store.waiting_invites(child).await.unwrap();
        let shown: Vec<_> = waiting.iter().map(|w| (w.label, w.hours_left)).collect();
        assert_eq!(shown, [(Label::Mum, 24), (Label::Friend, 24)]);
        assert!(store.waiting_invites(mum).await.unwrap().is_empty());

        store.accept_invite(&code, mum).await.unwrap();
        let waiting = store.waiting_invites(child).await.unwrap();
        assert!(waiting.len() == 1 && waiting[0].label == Label::Friend);
    }

    #[tokio::test]
    async fn an_expired_invite_is_not_waiting() {
        let Some(store) = database().await else {
            return;
        };
        let child = unique_user();
        let code = invited(&store, child).await;
        for (left, hours) in [("90 minutes", Some(2)), ("5 minutes", Some(1)), ("0", None)] {
            sqlx::query(
                "UPDATE family_invites SET expires_at = now() + $2::text::interval
                 WHERE code_hash = $1",
            )
            .bind(store.code_hash(&code))
            .bind(left)
            .execute(&store.pool)
            .await
            .unwrap();
            let waiting = store.waiting_invites(child).await.unwrap();
            assert_eq!(waiting.first().map(|w| w.hours_left), hours, "{left}");
        }
    }

    #[tokio::test]
    async fn only_its_helper_can_cancel_an_invite() {
        let Some(store) = database().await else {
            return;
        };
        let (child, stranger) = (unique_user(), unique_user() + 1);
        let code = invited(&store, child).await;
        let kept = invited(&store, child).await;
        let id = store.waiting_invites(child).await.unwrap().remove(0).id;
        assert!(!store.cancel_invite(stranger, &id).await.unwrap());
        for rubbish in ["", "x", "ម៉ាក់", &code] {
            assert!(!store.cancel_invite(child, rubbish).await.unwrap());
        }
        assert!(store.invite(&code).await.unwrap().is_some());

        assert!(store.cancel_invite(child, &id).await.unwrap());
        assert!(!store.cancel_invite(child, &id).await.unwrap());
        let gone = store.accept_invite(&code, stranger).await.unwrap();
        assert_eq!(gone, Accepted::Gone);
        assert!(store.invite(&kept).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn the_fourth_helper_and_the_sixth_person_are_refused() {
        let Some(store) = database().await else {
            return;
        };
        let (mum, children) = (unique_user(), unique_user() + 1);
        let mut codes = Vec::new();
        for child in 0..4 {
            codes.push(invited(&store, children + child).await);
        }
        // All at once, since that's when a limit is easiest to pass.
        let made = join_all(codes.iter().map(|code| store.accept_invite(code, mum))).await;
        let refused = made
            .into_iter()
            .filter(|made| *made.as_ref().unwrap() == Accepted::TooManyHelpers);
        assert_eq!(refused.count(), 1);
        assert_eq!(store.helpers_of(mum).await.unwrap().len(), 3);

        let (child, people) = (unique_user() + 2, unique_user() + 3);
        let spare = invited(&store, child).await;
        for person in 0..5 {
            linked(&store, child, people + person).await;
        }
        let made = store.accept_invite(&spare, people + 5).await.unwrap();
        assert_eq!(made, Accepted::TooManyPeople);
        assert_eq!(store.create_invite(child, Label::Dad).await.unwrap(), None);
    }

    #[tokio::test]
    async fn only_the_two_people_can_stop_a_link() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        for by in [child, mum] {
            let link = linked(&store, child, mum).await;
            assert_eq!(store.stop_link(link.id, mum + 1).await.unwrap(), None);
            assert!(store.stop_link(link.id, by).await.unwrap() == Some(link.clone()));
            assert_eq!(store.stop_link(link.id, by).await.unwrap(), None);
            assert!(store.helpers_of(mum).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn forget_removes_links_on_both_sides() {
        let Some(store) = database().await else {
            return;
        };
        let (child, person, mum) = (unique_user(), unique_user() + 1, unique_user() + 2);
        linked(&store, child, person).await;
        linked(&store, person, mum).await;
        let open = invited(&store, person).await;
        let gone = store.forget(person).await.unwrap();
        assert_eq!((gone.reports, gone.links.len()), (0, 2));
        assert!(store.people_of(child).await.unwrap().is_empty());
        assert!(store.helpers_of(mum).await.unwrap().is_empty());
        assert_eq!(store.invite(&open).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_helper_hears_once_that_the_guard_is_on() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        linked(&store, child, mum).await;
        let told = store.set_family_guard(mum, true).await.unwrap();
        assert!(told.len() == 1 && told[0].guard_on && told[0].last_worked.is_some());
        assert!(store.set_family_guard(mum, true).await.unwrap().is_empty());
        assert!(store.set_family_guard(mum, false).await.unwrap().is_empty());
        assert!(!store.helpers_of(mum).await.unwrap()[0].guard_on);
        // Off for a moment, which nobody was told.
        assert!(store.set_family_guard(mum, true).await.unwrap().is_empty());
        // A second helper who joins while it's on hears it too.
        linked(&store, child + 50, mum).await;
        let told = store.set_family_guard(mum, true).await.unwrap();
        assert!(told.len() == 1 && told[0].helper == child + 50);
    }

    #[tokio::test]
    async fn nothing_readable_is_stored() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let link = linked(&store, child, mum).await;
        let code = invited(&store, child).await;
        let saved: String =
            sqlx::query_scalar("SELECT family_links::text FROM family_links WHERE id = $1")
                .bind(link.id)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        let invite: String = sqlx::query_scalar(
            "SELECT family_invites::text FROM family_invites WHERE code_hash = $1",
        )
        .bind(store.code_hash(&code))
        .fetch_one(&store.pool)
        .await
        .unwrap();
        for saved in [saved, invite] {
            for user in [child, mum] {
                for readable in [
                    user.to_string(),
                    hex::encode(user.to_be_bytes()),
                    hex::encode(user.to_le_bytes()),
                    hex::encode(user.to_string()),
                ] {
                    assert!(!saved.contains(&readable));
                }
            }
            assert!(!saved.contains(&code) && !saved.contains(&hex::encode(&code)));
        }
        assert!(!format!("{link:?}").contains(&child.to_string()));
    }

    #[tokio::test]
    async fn links_sealed_with_another_secret_are_skipped() {
        let Some(store) = database().await else {
            return;
        };
        let (child, mum) = (unique_user(), unique_user() + 1);
        let link = linked(&store, child, mum).await;
        linked(&store, child + 50, mum).await;
        let other = Store::with_pool(store.pool.clone(), "another-secret-that-is-32-bytes-long");
        for sealed in [other.seal(Role::Helper, child).unwrap(), vec![1, 2, 3]] {
            sqlx::query("UPDATE family_links SET helper_sealed = $2 WHERE id = $1")
                .bind(link.id)
                .bind(sealed)
                .execute(&store.pool)
                .await
                .unwrap();
            let left = store.helpers_of(mum).await.unwrap();
            assert!(left.len() == 1 && left[0].helper == child + 50);
        }
    }

    #[tokio::test]
    async fn a_sealed_id_opens_only_in_its_own_role() {
        let store = offline();
        let sealed = store.seal(Role::Helper, 42).unwrap();
        assert_eq!(store.open(Role::Helper, &sealed).unwrap(), 42);
        assert!(store.open(Role::Protected, &sealed).is_err());
        assert_ne!(sealed, store.seal(Role::Helper, 42).unwrap());
    }
}
