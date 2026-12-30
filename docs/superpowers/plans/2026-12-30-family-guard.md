# Family Guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When `/guard` finds a High risk message, someone the person trusts is told the kind of scam and the time, never the message; and the bot's main commands get matching Sen banners.

**Architecture:** Links between two people live in Postgres (`src/store/family.rs`), with IDs hashed for lookup and encrypted for writing to them. `src/family.rs` owns the Telegram side: `/family`, accepting, alerts and the once-a-minute jobs. `src/private.rs` calls it after its own warning was sent. Banners are pictures on our website, attached to a text message as a large link preview above the text.

**Tech Stack:** Rust 1.96, teloxide 0.17, sqlx/Postgres, moka, `ring` (AES-256-GCM, random), `image`; Playwright and `web/src/art/sen.js` for pictures.

**Spec:** `docs/superpowers/specs/2026-12-30-family-guard-design.md`. Its "Every situation" tables bind Tasks 2 to 7.

**Order:** the scam rules (Task 1) are their own branch and release. Tasks 2 to 9 are one branch, `family-guard`.

## Global Constraints

- Private chat checks use nothing outside our server: no AI, no lookups, no link opened.
- An alert carries only the label, the kind of scam and the time. Never text, a link, a file name, or the sender.
- Never stored or logged: messages, names, photos, who sent a scam, a history of alerts. Logs never carry an ID, a label or an invite code.
- Limits: 3 helpers for a person, 5 people for a helper, invites 24 hours and one use, one alert for each sender every 6 hours, 5 alerts a day for a person, 3 practice alerts a day, 10 minutes before "guard off" is told, reminder every 30 days.
- All texts are fixed Khmer/English pairs in `src/verdict/family.rs`. Khmer comes from Gemini and the owner sees it first. Nothing says "safe" or សុវត្ថិភាព.
- Names from Telegram go through `escape` and `inert`.
- Scam alerts and High risk or Suspicious results never have a banner.
- No new dependencies. Comments only for the non-obvious, one short line.
- Before each commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` with `TEST_DATABASE_URL` set, `cargo run --bin eval`. No push and no release without the owner's yes.

## Review Focus

1. Two people open one invite at the same moment, or Accept is tapped twice → exactly one link (Task 2).
2. A helper whose Telegram name is a link, HTML, bidi text, or "ABA Bank" → shown inert, and the accept page still carries the warning (Task 3).
3. A button on an old message after the link ended → "This is no longer active", nothing changes (Task 3).
4. An invite opened in a group, or `/start family_` with rubbish after it → no link, a plain answer, no panic (Task 3).
5. A profile photo that is huge, broken or not square → a normal card, or the plain banner (Task 8).

---

### Task 1: Four scam rules (branch `more-scam-rules`, released first)

**Files:** Modify `src/analyzers/text.rs`, `src/analyzers/mod.rs`, `src/verdict.rs`; new `evals/results/rules-v39-*.json`.

**Interfaces:** Produces `Signal::{GroupMovedBait, FakeTelegramUpdate, CardOnPhone}`, rule names `group_moved_bait`, `fake_telegram_update`, `card_on_phone`, weight `0.5`; categories `Telegram`, `Malware`, `Account`; `RULES_VERSION = 39`. `AccountRental` also covers KHQR.

- [ ] **Step 1: Failing tests** in `text.rs`: `renting_a_khqr_is_an_account_rental`, `a_moved_group_that_wants_a_login_is_suspicious`, `a_telegram_update_from_a_link_is_suspicious`, `a_card_held_to_a_phone_is_suspicious`. Each has at least 6 Khmer and 6 English scams that must have the signal, and `real_messages_like_the_new_rules_stay_silent` has at least 20 that must have none, including: a plain "we moved, join t.me/…", a shop sharing its own KHQR, renting a house paid by KHQR, "update Telegram in Google Play", tap to pay in a shop, a bank's own warning about each scam, and a question about each.
- [ ] **Step 2:** Run each test by name; expect a compile error, then failures.
- [ ] **Step 3:** Add the rules, each excluding `NEWS_OR_WARNING` and `unless_about(TELLS)`. `GroupMovedBait` needs a moved group and one of: a link that isn't t.me or telegram.me, a request for a phone number, a login. `FakeTelegramUpdate` is silent when the only links are telegram.org, play.google.com or apps.apple.com. `CardOnPhone` needs a card held to a phone and one of: verify, cancel, refund, unblock, PIN.
- [ ] **Step 4:** Reasons in `verdict::reason`, from `khmer-result-17.json` once the owner approves them. Add the signals to `TEXT_RULE_SIGNALS` and `rule_category`.
- [ ] **Step 5:** All checks; the eval isn't worse than `evals/baseline.json`; never tune on `split: test`.

### Task 2: Links in the database

**Files:** Create `migrations/0014_family.sql`, `src/store/family.rs`; modify `src/store.rs` (`mod family;`, `forget`), `src/reports.rs`.

**Interfaces:** Produces:

```rust
pub enum Label { Mum, Dad, Grandma, Grandpa, Partner, Child, Friend, Other }
pub struct Link { pub id: i64, pub label: Label, pub helper: u64, pub protected: u64, pub guard_on: bool, pub last_worked: Option<NaiveDate> }
pub struct Invite { pub helper: u64, pub label: Label }
pub enum Accepted { Linked(Link), Already, Own, Gone, TooManyHelpers, TooManyPeople }
pub struct Forgotten { pub reports: u64, pub links: Vec<Link> }
impl Store {
    pub async fn create_invite(&self, helper: u64, label: Label) -> anyhow::Result<Option<String>>; // None: 5 people already
    pub async fn invite(&self, code: &str) -> anyhow::Result<Option<Invite>>;
    pub async fn accept_invite(&self, code: &str, protected: u64) -> anyhow::Result<Accepted>;
    pub async fn helpers_of(&self, protected: u64) -> anyhow::Result<Vec<Link>>;
    pub async fn people_of(&self, helper: u64) -> anyhow::Result<Vec<Link>>;
    pub async fn stop_link(&self, id: i64, by: u64) -> anyhow::Result<Option<Link>>; // None unless `by` is one of the two
    pub async fn stop_all_with(&self, user: u64) -> anyhow::Result<Vec<Link>>;
    pub async fn set_family_guard(&self, protected: u64, on: bool) -> anyhow::Result<Vec<Link>>; // on: also today's date; returns links whose helpers don't know yet that it's on
    pub async fn forget(&self, user_id: u64) -> anyhow::Result<Forgotten>;
}
```

Tables: `family_links` (id, helper_hash, protected_hash, helper_sealed, protected_sealed, label, since, guard_on default false, guard_off_at, told_on default false, last_worked, nudged_at, reminded_at default now(); unique helper_hash + protected_hash) and `family_invites` (code_hash primary key, helper_hash, helper_sealed, label, expires_at).

- [ ] **Step 1: Failing tests** in `src/store/family.rs`: `an_invite_makes_one_link_and_then_is_gone`, `two_people_accepting_at_once_make_one_link` (join two `accept_invite` calls: one `Linked`, one `Gone`), `your_own_invite_stays_usable`, `an_old_invite_is_gone`, `the_fourth_helper_and_the_sixth_person_are_refused`, `only_the_two_people_can_stop_a_link`, `forget_removes_links_on_both_sides`, `nothing_readable_is_stored` (no column holds the ID's bytes or digits, or the code), `links_sealed_with_another_secret_are_skipped`.
- [ ] **Step 2:** Run with `TEST_DATABASE_URL`; expect failure.
- [ ] **Step 3:** Implement. Hashes use the existing `mac` with purposes `family helper`, `family protected`, `family invite`. The sealing key is `mac(b"family key", &[])`; a sealed ID is a random 12-byte nonce and then the AES-256-GCM output, with the role as associated data. A code is 16 random bytes in URL-safe base64. Accepting deletes the invite with `DELETE … RETURNING` in the same transaction that inserts the link and locks both people's rows with `pg_advisory_xact_lock`, so the limits hold.
- [ ] **Step 4:** Tests pass. Commit: `Keep family links in the database`.

### Task 3: `/family`, inviting and accepting

**Files:** Create `src/family.rs`, `src/verdict/family.rs`; modify `src/bot.rs`, `src/main.rs`, `src/verdict.rs`, `src/welcome.rs`, `src/private.rs` (button under `GUARD_ON`).

**Interfaces:** Consumes Task 2. Produces `family::command(bot, to, (sender, lang), services)`, `family::open_invite(bot, to, code, (sender, lang), services)`, `family::is_family(CallbackQuery) -> bool`, `family::handle_callback(bot, query, services)`, `family::button(lang) -> InlineKeyboardButton`, and `Services.family: Family`, whose `helpers(protected: u64, store: &Store) -> Arc<Vec<Link>>` keeps answers for 10 minutes and whose `forget(user: u64)` drops them. Callback data starts with `fam:`.

- [ ] **Step 1: Failing tests**, one for each row of the spec's "Setting up" table, named after the row, plus: `a_helpers_name_cannot_be_a_link_or_markup`, `the_accept_page_always_warns`, `an_old_button_after_the_link_ended_changes_nothing`, `rubbish_after_family_is_a_plain_answer`, `an_invite_never_opens_in_a_group`, `every_family_button_fits_64_bytes`.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement. The share button is `https://t.me/share/url` with the invite link and a ready text. The accept page asks Telegram for the helper's name with `get_chat`. A stop is applied in memory first and then saved; if saving fails, alerts stay paused and the person is asked to try again.
- [ ] **Step 4:** Add `/family` to the menus, `COMMANDS`, `/help`, the welcome and `GUARD_ON`. Tests pass. Commit: `Add /family to connect two people`.

### Task 4: Alerts

**Files:** Modify `src/private.rs`, `src/guard.rs`, `src/family.rs`, `src/verdict/family.rs`.

**Interfaces:** Produces `Guard::claim_family_alert(&self, protected: u64, sender: u64) -> Option<FamilyAlert>` with `FamilyAlert { last_today: bool }`, and `family::alert(bot, protected: u64, sender: u64, category: Option<ScamCategory>, services)`.

- [ ] **Step 1: Failing tests**, one for each row of the spec's "When a scam arrives" table, plus `an_alert_never_carries_the_message_or_the_sender`: send a scam with a unique word, link, file name and sender name, and assert that no call to a helper's chat contains any of them.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement. `private::check` calls `family::alert` only after `warn` returned `Some` and only for `Warning::HighRisk`. The protected person's warning gets the "your helper is told too" line only when at least one helper will be told. The time is Cambodia time, 12-hour. "What to say" starts with calling the bank and has a button to that scam's `/scams` card.
- [ ] **Step 4:** Tests pass. Commit: `Tell a helper when someone gets a High risk message`.

### Task 5: Practice alert and "Tell my family"

**Files:** Modify `src/family.rs`, `src/bot.rs`, `src/welcome.rs`, `src/verdict/family.rs`.

**Interfaces:** Produces `family::add_tell_button(keyboard, category, lang)`, used by High risk results and by "I was scammed", in the person's own chat and only when they have a helper.

- [ ] **Step 1: Failing tests:** `a_practice_alert_reaches_both_and_says_practice`, `only_three_practice_alerts_a_day`, `their_own_check_tells_nobody_until_they_tap`, `the_tell_button_needs_a_helper`, `tapping_tell_twice_sends_one_alert`, `suspicious_results_have_no_tell_button`.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement; tests pass. Commit: `Add a practice alert and "Tell my family"`.

### Task 6: Stopping, changes and reminders

**Files:** Modify `src/family.rs`, `src/store/family.rs`, `src/private.rs`, `src/reports.rs`, `src/main.rs`.

**Interfaces:** Produces `family::keep_telling(bot, services)`, a once-a-minute job, and `Store::family_due(&self) -> anyhow::Result<Due>` with `Due { guard_off: Vec<Link>, not_on_yet: Vec<Link>, reminders: Vec<Link> }`, which marks what it returns as told.

- [ ] **Step 1: Failing tests**, one for each row of the spec's "Stopping and changes" table that code can show, plus `guard_off_is_told_after_ten_minutes_even_after_a_restart` and `a_failed_notice_does_not_stop_the_others`.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement. Due times live in the table, so a restart loses nothing. `private::on_connection` saves on and off; `private::check` calls `set_family_guard(owner, true)` at most once a day for each person. A `BotBlocked` or deactivated answer ends that person's links and tells the other side.
- [ ] **Step 4:** Tests pass. Commit: `Tell families when the guard stops`.

### Task 7: Banners for the main commands

**Files:** Create `web/public/bot/<name>-<km|en>-v1.png` (1280×720), `src/banner.rs`; modify `src/bot.rs`, `src/protect.rs`, `src/private.rs`, `src/quiz.rs`, `src/family.rs`.

| Name | Where | Sen | Line |
|---|---|---|---|
| `welcome` | `/start` | waving, magnifying glass | Check before you click or pay |
| `scams` | `/scams` | magnifying glass on a hook | Know the tricks |
| `quiz` | `/quiz` | thinking, question mark | Scam or not? |
| `guard` | the guard goes on | holding a shield | CheckSen is protecting you · CheckSen កំពុងការពារអ្នក (the owner's words) |
| `protect` | `/protect` goes on | shield, chat bubbles | This group is protected from scams → *see note* |
| `family` | the invite | shield, a heart | Your family wants to protect you |
| `connected` | the family card's plain version | shield between two people | Your family is connected |

*Note:* "protected from scams" promises too much, so the line is "CheckSen is watching this group".

No banner: check results, alerts, `/check`, `/forget`, `/privacy`, `/lang`, `/suggest`, `/help`, and errors. Those are for reading fast or for serious moments.

**Interfaces:** Produces `banner::above(name: Banner, lang: Lang) -> LinkPreviewOptions` with `url = https://checksen.horizxon.tech/bot/<name>-<lang>-v1.png`, `prefer_large_media: true`, `show_above_text: true`.

- [ ] **Step 1: Failing tests:** `each_main_command_has_its_banner_in_its_language`, `results_alerts_and_serious_answers_have_no_banner`, `every_banner_file_exists_in_both_languages` (reads `web/public/bot`), `no_banner_is_over_300_kb`.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Make the pictures from one template (`checksen-posts/2026-12-30-family-banners/make.mjs`, outside the repo), and show each to the owner before use. Then implement `banner.rs` and attach it.
- [ ] **Step 4:** On the test bot, look at every banner on a phone in light and dark mode, with the website reachable and not. The website is released before the bot, so Telegram finds the pictures.
- [ ] **Step 5:** Tests pass. Commit: `Add Sen banners to the main commands`.

### Task 7b: Short texts under the banners

The banner says what it is, so the text is only what to do. One icon and one idea on each line, at most 6 lines before the buttons, details one tap away.

**Files:** Modify `src/verdict.rs`, `src/verdict/family.rs`, `src/verdict/quiz.rs`, `src/bot.rs`.

| Text | Becomes |
|---|---|
| `/guard` | 1️⃣ Settings → Chat Automation (iPhone: Settings → Edit) · 2️⃣ Paste `CheckSen_bot` → Add · 3️⃣ Choose the chats · 🔒 Checked on our server, not saved (/privacy) |
| The guard goes on | ✅ It's on · 🔔 I'll tell you here if I see scam signs · 🤫 The sender won't know · 🔒 /privacy |
| `/start`, `/scams`, `/quiz`, `/protect`, `/family`, the invite and connected | The same way, one line for each thing to do |

- Steps are always written as text too: a picture may not load, and a screen reader can't read it.
- The accept page keeps its warning and what the helper sees, in full.
- What leaves a short text must still be said in `/privacy` or `/help`. That a tagged message can go to AI stays in `/privacy`.
- Check results, alerts and "I was scammed" keep their words.

- [ ] **Step 1: Failing tests:** `a_text_under_a_banner_is_at_most_six_short_lines`, `the_guard_steps_make_sense_without_the_picture`, `privacy_still_says_what_the_guard_text_left_out`.
- [ ] **Step 2:** Run them; expect failure. Shorten the English, get the Khmer from Gemini, show both to the owner.
- [ ] **Step 3:** Tests pass. Commit: `Shorten the texts under the banners`.

### Task 7c: A video of the guard steps

A silent looping MP4 (Telegram plays it by itself), 10 to 15 seconds, 720×1280 or smaller and under 3 MB, one for each language, drawn from the owner's real screens: Settings, Chat Automation, `@CheckSen_bot`, Add, the chats, "It's on". No real names or chats in it.

**Files:** Create `assets/guard-<km|en>.mp4`; modify `src/private.rs`, `src/bot.rs`.

- [ ] **Step 1: Failing tests:** `the_guard_steps_come_with_the_video_in_their_language`, `without_the_video_the_steps_still_come`, `the_video_is_uploaded_once_and_then_reused`.
- [ ] **Step 2:** Make the video, show it to the owner, then send it with `send_animation` and the steps as its caption. It takes the place of the `/guard` banner, since a message has room for one of them.
- [ ] **Step 3:** Tests pass. Commit: `Show the guard steps as a video`.

### Task 8: Family card with photos

**Files:** Create `src/family/card.rs`, `assets/family-card-km.png`, `assets/family-card-en.png`; modify `src/family.rs`.

**Interfaces:** Produces `card::draw(lang: Lang, helper: Option<&[u8]>, protected: Option<&[u8]>) -> anyhow::Result<Vec<u8>>` (JPEG, 1280×720).

- [ ] **Step 1: Failing tests:** `photos_become_circles`, `a_missing_photo_is_a_person_icon`, `a_broken_huge_or_long_photo_still_gives_a_card`, `the_card_goes_only_to_the_two_people`, `no_card_falls_back_to_the_banner`, `the_invite_never_shows_a_photo`.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement with `image` on a blocking thread. Photos come from `get_user_profile_photos` (one, the middle size), at most 5 MB, decoded with a 4096-pixel limit, in memory only. Names go in the caption.
- [ ] **Step 4:** Tests pass. Commit: `Show both people on the family card`.

### Task 9: Privacy, guide pictures and the real try

**Files:** Modify `src/verdict.rs` (`/privacy`, `/help`, `GUARD_HOW`), `README.md`, `CLAUDE.md` (the HMAC rule), `web/src/text/guide.js` and the privacy section (both languages); setup screenshots in `web/public/bot/`.

- [ ] **Step 1:** Update every privacy text in this same branch, saying what is saved, that IDs are encrypted, and that `/forget` deletes it. Existing privacy tests, plus `privacy_mentions_family_links`.
- [ ] **Step 2:** Setup pictures for iPhone and Android, with the place to tap marked and nothing personal in them.
- [ ] **Step 3:** On the test bot, walk through every row of "Every situation" that a phone can show, with two real accounts, in Khmer and English.
- [ ] **Step 4:** One fresh reviewer checks the whole branch against the spec, privacy first.
- [ ] **Step 5:** The owner tries it with their family, and one older person sets it up while we only watch. Fix where they stop.
- [ ] **Step 6:** Release only after the owner's yes: website first, then the bot.
