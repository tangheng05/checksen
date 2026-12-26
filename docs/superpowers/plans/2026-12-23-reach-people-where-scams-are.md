# Reach People Where Scams Are: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Warn people about scams in their own private chats, let anyone tag the bot in any chat, and give people a warning and a quiz worth sharing.

**Architecture:** Every feature reuses the checking pipeline in `src/bot.rs` (`check` → `Outcome` → `Reply`). Private chats get a stricter mode of it that sends nothing to outside services. Each feature's Telegram handling lives in its own small file (`src/private.rs`, `src/guest.rs`, `src/share.rs`, `src/quiz.rs`), as `src/guide.rs` and `src/inline.rs` do today.

**Tech Stack:** Rust 1.96, teloxide 0.17 (Bot API 9.1), sqlx/Postgres, moka.

**Spec:** the week plan the owner approved on 2026-12-23, summed up in Goal and in each task's Behaviour. `CLAUDE.md` in the repo root binds every task.

## Global Constraints

- Message text, images, files, names and transcripts are never stored or logged, including in error logs and `Debug` output. People are stored only as an HMAC of their Telegram ID; no task here adds a table or column.
- Private chat guard: no AI, no VirusTotal, no MalwareBazaar, no Safe Browsing, no URLhaus, no domain-age lookup, no link opened. It never writes in the watched chat.
- All user-facing text is a fixed Khmer/English pair in `src/verdict.rs` or a submodule of it. Use the Khmer in this plan verbatim. No text says "safe" or សុវត្ថិភាព; tests enforce it.
- Every string from a message or profile passes through `escape`, and attacker-controlled ones also through `inert`, `visible` or `defang`.
- Code comments: only for something non-obvious, one short line. No comments that restate code.
- Commits: short human titles like `git log` shows, no body unless needed. Never a `Co-Authored-By`, "Generated with" or session line. Do not push; the controller pushes.
- Before each commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo run --bin eval`.
- No new dependencies.

## Review Focus

1. Telegram's own login-code chat (user 777000) reaches the private guard → ignored before any check (Task 3).
2. The owner's own messages, and the owner's chat with CheckSen itself → never checked, so the bot can't warn about its own warnings (Task 3).
3. A sender whose name is a link, HTML or bidi text → shown inert in the warning (Task 3).
4. A tagged message the library can't parse → dropped without its content reaching the logs (Task 4).
5. An old or hand-made quiz or share payload (`q:999:9:9`, `warn:Nope`) → ignored, no panic (Tasks 5 and 6).

---

### Task 1: "Money sent by mistake, send it back" rule

**Files:** Modify `src/analyzers/text.rs`, `src/analyzers/mod.rs`, `src/verdict.rs`; create the new `evals/results/rules-v26-*.json` by running the eval.

**Interfaces:** Produces `Signal::ReturnTransfer`, rule name `"return_transfer"`, weight `0.5`, `ScamCategory::Mule` in `rule_category`, `RULES_VERSION = 26`.

- [ ] **Step 1: Failing test** `a_mistaken_transfer_to_send_back_is_suspicious` in `text.rs`. Each of these has the signal, and `verdict::decide(&check(text)) == Level::Suspicious`:
  - `ខ្ញុំផ្ទេរលុយច្រឡំទៅគណនីបង សូមបងផ្ទេរមកវិញផង`
  - `បង ខ្ញុំវេរលុយខុសចូលគណនីបង $200 ជួយផ្ញើត្រឡប់មកលេខគណនីនេះវិញបន្តិច`
  - `Hi, I sent $300 to your account by mistake. Please send it back to this account.`
  - `I accidentally transferred money to you, can you return it to my other account quickly?`

  None of these has the signal:
  - `ខ្ញុំផ្ទេរលុយច្រឡំទៅគណនីគេ ត្រូវធ្វើម៉េចទើបយកលុយមកវិញបាន?`
  - `បើអ្នកផ្ទេរប្រាក់ខុស សូមទាក់ទងធនាគាររបស់អ្នកភ្លាមៗ`
  - `Sorry, I sent the wrong file by mistake. I'll send it back tomorrow.`
  - `ប៉ូលិសព្រមាន៖ ជនបោកប្រាស់ផ្ទេរលុយចូលគណនីអ្នក រួចថាច្រឡំ ហើយសុំឱ្យផ្ទេរត្រឡប់មកវិញ`
- [ ] **Step 2:** Run `cargo test a_mistaken_transfer`; expect a compile error or failure.
- [ ] **Step 3:** Add the rule next to `WrongTransfer`, excluding `NEWS_OR_WARNING`. Accept the spellings ច្រឡំ and ច្រលំ, and the verbs ផ្ទេរ, ផ្ញើ, វេរ. If excluding the police warning needs a wider `NEWS_OR_WARNING`, keep the change to this rule.
- [ ] **Step 4:** Add the reason in `verdict::reason`:
  - km: `សារនេះប្រាប់ថាគេផ្ទេរលុយច្រឡំមកអ្នក ហើយសុំឱ្យអ្នកផ្ទេរត្រឡប់ទៅវិញ។ លុយនោះអាចជាលុយដែលគេបោកពីអ្នកដទៃ។ កុំផ្ទេរទៅវិញដោយខ្លួនឯង។ សូមតេទៅធនាគាររបស់អ្នក ហើយឱ្យធនាគារជាអ្នកដោះស្រាយ។`
  - en: `This message says money was sent to you by mistake and asks you to send it back. It may be money stolen from someone else. Don't send it back yourself. Call your bank and let them return it.`
- [ ] **Step 5:** Run all checks. The eval must not be worse than `evals/baseline.json`; do not tune on `split: test` rows. Commit the code and the new result files: `Catch "I sent you money by mistake" messages`.

### Task 2: Checks that send nothing outside

**Files:** Modify `src/analyzers/link.rs`, `src/bot.rs`, `src/main.rs` (build the second checker).

**Interfaces:** Produces:
- `LinkChecker::offline() -> reqwest::Result<Self>`: its `check` and `check_without_visiting` use only the link's own text (`url_signals`, `lookalike_signals`, `destination`, `sites::identify`, `program_in_path`). `in_file` keeps its present meaning.
- `Services.offline_links: Arc<LinkChecker>`.
- In `bot.rs`, `enum Care { Asked, Group, Private }` replaces `Progress.quiet: bool`. `Asked` behaves as `quiet: false` and `Group` as `quiet: true` today. `Private` behaves as `Group`, and also skips MalwareBazaar and uses `offline_links`.
- `Progress::private(bot, to, lang, owner: u64) -> Progress`, and `Progress::links<'s>(&self, services: &'s Services) -> &'s LinkChecker`.

- [ ] **Step 1: Failing tests.** In `link.rs`, `offline_checks_use_only_the_link_itself`: give an offline checker a Safe Browsing and an abuse.ch client pointed at a local listener that counts connections (follow the existing tests' way of faking servers; if the clients can't be pointed elsewhere, assert that `offline()` holds `None` for both and never fills `rdap_servers`). A lookalike bank link still gets `Signal::Lookalike`, `age_days` is `None`, and there are 0 connections. In `bot.rs`, `private_checks_never_leave_the_server`: with `Progress::private`, `model(..)` is `None`, `transcriber` and `listener` are `None`, `links(..)` is the offline checker (`std::ptr::eq`), and `lookups` returns `(None, None)` even with VirusTotal and abuse.ch clients set.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement. Every use of `services.links` in the pipeline (text, photo, album, file, packed QR, caption) goes through `progress.links(services)`; `grep -n "services.links" src/bot.rs` must then show only `Progress::links`. `inline.rs` keeps using `services.links`.
- [ ] **Step 4:** Run all checks; the existing group tests must pass unchanged in meaning. Commit: `Add a check that sends nothing to outside services`.

### Task 3: Private chat guard

**Files:** Create `src/private.rs`. Modify `src/bot.rs`, `src/guard.rs`, `src/main.rs`, `src/verdict.rs`, `README.md`, `web/src/text/en.json`, `web/src/text/km.json`, `CLAUDE.md`.

**Interfaces:**
- Consumes `Progress::private` and `Care::Private` from Task 2.
- Produces in `bot.rs`: `pub async fn check_private(bot: &Bot, msg: &Message, owner: u64, lang: Lang, services: &Services) -> Option<Arc<Reply>>`, which returns a reply only when `worth_warning`. It accepts what `watch` accepts (move that condition into `fn quietly_checkable(msg: &Message) -> bool` and use it in both), and caches under `guard.key(("private", from_id, key))`.
- Produces in `guard.rs`: `admit_private(&self, owner: u64) -> bool`, 200 an hour, its own counter.
- Produces in `private.rs`: `on_connection(Bot, BusinessConnection, Arc<Services>)`, `watch(Bot, Message, Me, Arc<Services>)`, and `#[derive(Default)] pub struct Owners` (a moka cache from connection id to owner id, chat id and `is_enabled`; 1 hour, 100,000 entries), held as `Services.owners`.

**Behaviour:**
- `main.rs` routes `filter_business_connection` to `on_connection`, and `filter_business_message` and `filter_edited_business_message` to `watch`. `watch` spawns its work, as `watch_protected` does.
- The owner comes from `Owners`, or from `bot.get_business_connection(id)` on a miss. Every connection update replaces the cached entry. A disabled connection is never checked.
- A pure `fn should_check(msg: &Message, owner: UserId, me: UserId) -> bool` is false when the message has no `from`, when `from` is the owner, the bot itself or Telegram (`UserId::is_telegram`), when `sender_business_bot` is set, or when the chat is the bot's own.
- A message that isn't forwarded is also judged by its direct sender: `apply_sender` gets a personal `Sender` built from `msg.from`, so an "ABA Bank Support" account counts. It must not appear as "forwarded from".
- The warning goes to the owner's chat with the bot, in the owner's saved language, once per message (`first_warning(owner, msg.id)`), with the usual report and rating buttons. It counts in `stats` and is remembered with `guard.remember(owner, ..)`, so "is it real?" works there.
- A failed send logs the error only at `debug`, with no message content.
- 👎 on a warning must not offer to share: the warning replies to nothing, so `feedback.rs` already finds no original. Pin that in a test if it can be done without a network.

**Texts** (`verdict.rs`):
- `GUARD_HOW`, sent for `/guard`, `/start guard` and `/start bizChat…`:
  - km: `🛡 ឱ្យ CheckSen ជួយមើលឆាតឯកជនរបស់អ្នក\n\n1. ក្នុង Telegram ចូល Settings → Chat Automation (លើ iPhone៖ Settings → Edit → Chat Automation)។\n2. វាយ @CheckSen_bot រួចចុច Add។\n3. ជ្រើសរើសឆាតដែលឱ្យខ្ញុំពិនិត្យ។ ខ្ញុំមិនត្រូវការសិទ្ធិអ្វីទេ អ្នកអាចបិទសិទ្ធិទាំងអស់បាន។\n\nពេលមានគេផ្ញើសារ link កូដ QR ឬឯកសារ ដែលមានសញ្ញាបោកប្រាស់ច្បាស់ៗមកអ្នក ខ្ញុំនឹងប្រាប់អ្នកនៅទីនេះ។ អ្នកផ្ញើមើលមិនឃើញអ្វីទេ ហើយខ្ញុំមិនដែលឆ្លើយជំនួសអ្នកឡើយ។\n\nសារទាំងនេះត្រូវបានពិនិត្យតែនៅលើម៉ាស៊ីនមេរបស់ CheckSen ប៉ុណ្ណោះ។ ខ្ញុំមិនផ្ញើវាទៅ AI ឬសេវាខាងក្រៅ ហើយមិនរក្សាទុកវាទេ។ បើចង់ឈប់ សូមដកខ្ញុំចេញនៅកន្លែងដដែល។`
  - en: `🛡 Let CheckSen watch your private chats\n\n1. In Telegram, open Settings → Chat Automation (on iPhone: Settings → Edit → Chat Automation).\n2. Type @CheckSen_bot and tap Add.\n3. Choose which chats I may check. I don't need any permissions, so you can turn them all off.\n\nWhen someone sends you a message, link, QR code or file with clear scam signs, I'll tell you here. The other person sees nothing, and I never reply for you.\n\nThese messages are checked only on CheckSen's own server. They never go to AI or any outside service, and I don't save them. To stop, remove me in the same place.`
- `GUARD_ON`:
  - km: `🛡 រួចរាល់! ខ្ញុំកំពុងជួយមើលឆាតដែលអ្នកបានជ្រើសរើស។ បើឃើញសញ្ញាបោកប្រាស់ ខ្ញុំនឹងប្រាប់អ្នកនៅទីនេះ។ អ្នកផ្ញើមើលមិនឃើញទេ។ សារទាំងនោះមិនទៅ AI ឬសេវាខាងក្រៅ ហើយខ្ញុំមិនរក្សាទុកទេ។`
  - en: `🛡 It's on. I'm watching the chats you chose. If I see scam signs, I'll tell you here, and the sender won't know. Those messages never go to AI or outside services, and I don't save them.`
- `GUARD_OFF`: km `ខ្ញុំឈប់មើលឆាតឯកជនរបស់អ្នកហើយ។ ចុច /guard បើចង់បើកម្តងទៀត។` / en `I've stopped watching your private chats. Tap /guard to turn it on again.`
- `pub fn guard_warning(name: &str, verdict: &str, lang: Lang) -> String` (HTML; an empty name becomes `អ្នកម្នាក់` / `someone`):
  - km: `🛡 <b>ប្រយ័ត្នជាមួយ {name}</b>\nគេទើបផ្ញើសារដែលមានសញ្ញាបោកប្រាស់មកអ្នក។ បើជាមិត្តភក្តិ ឬសាច់ញាតិ សូមតេសួរគេសិន ព្រោះគណនីគេអាចត្រូវគេលួច។\n\n{verdict}`
  - en: `🛡 <b>Careful with {name}</b>\nThey just sent you a message with scam signs. If it's a friend or relative, call them first: their account may be stolen.\n\n{verdict}`
- Command menu for `guard`: km `ជួយមើលឆាតឯកជនរបស់ខ្ញុំ` / en `Watch my private chats for scams`.
- One sentence in `HELP_BODY`: km `ផ្ញើ /guard ដើម្បីឱ្យខ្ញុំជួយមើលឆាតឯកជនរបស់អ្នក ហើយប្រាប់តែអ្នក ពេលឃើញសញ្ញាបោកប្រាស់។` / en `Send /guard and I'll watch your private chats and tell only you when something has scam signs.`
- One sentence in `PRIVACY_REST`: km `បើអ្នកបើក /guard សារក្នុងឆាតឯកជនត្រូវបានពិនិត្យតែនៅលើម៉ាស៊ីនមេរបស់ CheckSen មិនទៅ AI ឬសេវាខាងក្រៅ ហើយមិនរក្សាទុកទេ។` / en `If you turn on /guard, messages in your private chats are checked only on CheckSen's server: they never go to AI or outside services, and aren't saved.`

- [ ] **Step 1: Failing tests:** `should_check` for each case under Behaviour; a sender named `ABA Bank Support` whose text has a phone number gives a warning, and the reply text lacks the "forwarded from" line; `guard_warning("<b>t.me/x</b>\u{202E}", ..)` holds no raw tag, bidi character or tappable link; `Owners` returns the replaced state after a disable; `admit_private` stops at 200 without touching `admit`; `/start bizChat123` and `/start guard` give `GUARD_HOW`; the "never say safe" tests cover the new texts.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Update the docs: README (What it checks, Commands, a short "In your private chats" section, the Privacy table, `start=guard` in deep links, and Secretary Mode in @BotFather as a setup step); both website JSON files (one FAQ entry and one privacy detail, following the shape of their neighbours); `CLAUDE.md` (one Privacy bullet: `Private chat guard checks use nothing outside the server, because the other person never agreed.`, and Secretary Mode under "Outside the code"). Run `cd web && npm run build`.
- [ ] **Step 5:** Run all checks. Commit in two: `Watch private chats and warn only their owner`, then `Document the private chat guard`.

### Task 4: Tag the bot in any chat

**Files:** Create `src/guest.rs`. Modify `src/main.rs`, `src/bot.rs`, `README.md`, both website JSON files, `CLAUDE.md`, `src/verdict.rs` (one help sentence).

**Why not the library:** teloxide 0.17 has no `guest_message`. It turns one into `UpdateKind::Error(serde_json::Value)`, and its dispatcher then logs the whole value, message text included. So guest updates must be taken out of the stream before the dispatcher sees them.

**Interfaces:** Produces in `guest.rs`:
- `pub async fn allow_guest_updates(bot: &Bot) -> anyhow::Result<()>`: one raw `getUpdates` POST (`timeout: 0, limit: 1`, no offset, so nothing is confirmed) with `allowed_updates` naming every kind `main.rs` handles plus `guest_message`. Telegram keeps that setting for later calls that leave it out.
- `pub struct Listener<L>`, an `UpdateListener` around teloxide's polling listener. It ignores `hint_allowed_updates`, so the setting above holds. Its stream removes every `UpdateKind::Error` update, sends guest ones to the handler, and logs others only by their top-level key name.
- `fn parse(update: &serde_json::Value) -> Option<Guest>`, with `struct Guest { query_id: String, message: Message }`.
- `pub async fn handle(bot, guest, me, services)`.

**Behaviour:**
- It checks the replied-to message, or else the tagging message without the `@CheckSen_bot` mention. An explicit tag is a request, so it uses `Care::Asked`, like `/check` in a group, with the same per-person limit (`guard.admit`) and the asker's saved language. Nothing about the asker is saved.
- It sends no progress messages (the bot isn't in that chat) and no buttons, and gives exactly one answer: raw `answerGuestQuery` with `guest_query_id` and an `InlineQueryResultArticle` whose HTML content is the reply text. An empty tag gets the existing `GREETING`. Over the limit gets `RATE_LIMITED` once, then silence.
- If `allow_guest_updates` fails at start, log a warning and run with the ordinary polling listener, so the bot never fails to start because of this feature.
- Errors from raw calls must not print the URL, because it holds the bot token (`reqwest::Error::without_url`).

- [ ] **Step 1: Failing tests:** `parse` reads a guest update with a replied-to message (JSON in Bot API 10 shape) and returns `None` for a broken one; the listener's stream, fed a fake inner stream of [normal message, guest update, unknown update], passes on only the normal message and hands over exactly one guest; the target is the replied-to message when there is one, else the text without the mention; the allowed list contains `guest_message` and every kind the dispatcher handles.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Docs: README "In any chat" (tag it; Guest Mode in @BotFather; not in secret chats or chats that block copying), website FAQ and privacy lines saying a tagged message is checked like one sent to the bot and may go to AI, `CLAUDE.md` "Outside the code", and one sentence in `HELP_BODY`: km `ក្នុងឆាតណាក៏បាន ឆ្លើយតបសារមួយ ហើយវាយ @CheckSen_bot ខ្ញុំនឹងពិនិត្យវានៅទីនោះ។` / en `In any chat, reply to a message with @CheckSen_bot and I'll check it there.`
- [ ] **Step 5:** Run all checks. Commit: `Check a message when someone tags the bot in any chat`, then `Document tagging the bot`.

### Task 5: "Warn my family" button

**Files:** Create `src/share.rs`. Modify `src/inline.rs`, `src/bot.rs`, `src/private.rs`, `src/main.rs`, `src/verdict.rs`, `README.md`.

**Interfaces:** Produces:
- `Scam::of(category: ScamCategory) -> Option<Scam>`: Otp and Account → Codes; Mule → MoveMoney; Authority → Officials; Prize → Prize; Job and Recruitment → Jobs; Shop → Shopping; Malware → Apps; Family → Family; Telegram → Telegram; Extortion → Sextortion; anything else → None.
- `Scam::warning(self, lang) -> String` (plain text): the card's title, `how`, `spot` and `act`, then km `🔎 សង្ស័យសារណា ផ្ញើទៅឆែកសិន៖ t.me/CheckSen_bot` / en `🔎 Not sure about a message? Check it first: t.me/CheckSen_bot`. No `SCAMS_REPORT` line.
- `share::add_button(keyboard: Option<InlineKeyboardMarkup>, reply: &Reply, lang: Lang) -> Option<InlineKeyboardMarkup>`: adds a last row, `📣 ប្រាប់គ្រួសារឱ្យប្រយ័ត្ន` / `📣 Warn my family`, only for High risk with a known `Scam`. It is a `switch_inline_query` button carrying `warn:{scam:?}`.
- `share::result(query: &str, lang: Lang) -> Option<InlineQueryResult>`.
- `Services.inline: bool`, from `me.supports_inline_queries` at start.

**Behaviour:** The button shows on private replies (`respond`, when the chat is private) and on guard warnings, never in groups, and only when `services.inline`. `inline::handle` asks `share::result` first; the shared text never contains any part of the original message.

- [ ] **Step 1: Failing tests:** every `ScamCategory` maps as listed; `warn:Codes` gives an article with the warning and `warn:Nope` and `warn:` give `None`; the button is missing for Suspicious, for an unknown category and when `inline` is false; warnings never say "safe" and stay under 4,096 characters.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement; one README line.
- [ ] **Step 4:** Run all checks. Commit: `Let people warn their family about a scam`.

### Task 6: "Scam or not?" quiz

**Files:** Create `src/quiz.rs` and `src/verdict/quiz.rs` (texts, `pub mod quiz;` in `verdict.rs`). Modify `src/bot.rs`, `src/main.rs`, `src/inline.rs`, `src/share.rs`, `src/verdict.rs`, `README.md`, `CLAUDE.md` ("All user-facing text is … in `verdict.rs`" also names `verdict/`).

**Interfaces:** Produces `/quiz` and `/start quiz`, callbacks starting `q:`, and `quiz:<score>` as a `share::result` query.

**Behaviour:**
- A round is 5 of the 12 questions, picked by a seed so that each has at least one real and at least two scam messages, none repeated. All state is in the callback data, `q:<seed>:<index>:<score>:<answer>`, at most 64 bytes. Nothing is stored. A score someone edits by hand harms nobody.
- One message, edited in place: the question with two buttons, `🚩 បោក` / `🚩 Scam` and `👌 ធម្មតា` / `👌 Ordinary`; then whether they were right, the reason, and `បន្ទាប់ ▶️` / `Next ▶️`; then the score out of 5, `🔁 លេងម្តងទៀត` / `🔁 Play again`, and, when `services.inline`, `📣 អញ្ជើញមិត្តលេង` / `📣 Challenge a friend`.
- The shared text: km `ខ្ញុំបាន {score}/5 ក្នុងល្បែង «បោក ឬអត់?»។ អ្នកវិញ? សាកមើល៖ t.me/CheckSen_bot?start=quiz` / en `I got {score}/5 in "Scam or not?". Can you beat me? t.me/CheckSen_bot?start=quiz`. Digits stay Latin.
- The language comes from the message being edited, as `guide.rs` does. Examples are sent as plain text, with link previews off.

**Questions** (scam? · message · reason; write natural English for each, the same length and tone):
1. scam · `សួស្តី នេះជាបុគ្គលិកធនាគារ។ គណនីរបស់អ្នកមានបញ្ហា សូមផ្ញើលេខកូដ ៦ ខ្ទង់ ដែលទើបចូលទូរស័ព្ទមកខ្ញុំ។` · `ធនាគារមិនដែលសុំលេខកូដទេ។ អ្នកណាបានលេខកូដ អាចចូលគណនីរបស់អ្នកបាន។`
2. real · `លេខកូដរបស់អ្នកគឺ 482913។ កុំប្រាប់លេខនេះទៅអ្នកណាឡើយ។` · `នេះជាសារលេខកូដធម្មតា ពេលអ្នកកំពុងចូលគណនីខ្លួនឯង។ វាក្លាយជាល្បិចបោក ពេលមានគេសុំលេខនេះពីអ្នក។`
3. scam · `បង ខ្ញុំត្រូវការលុយបន្ទាន់ ខ្ចី $200 សិនបានទេ? ស្អែកសងវិញ។ ផ្ញើតាម QR នេះណា កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។` · `គណនីមិត្តភក្តិអាចត្រូវគេលួច។ គេមិនឱ្យតេ ព្រោះខ្លាចអ្នកដឹង។ តេសួរមិត្តសិន ហើយមើលឈ្មោះលើ QR។`
4. real · `ឥវ៉ាន់បងនឹងដល់រសៀលនេះ។ អ្នកដឹកនឹងតេមកបងមុនពេលទៅដល់ ហើយបងបង់លុយពេលទទួលឥវ៉ាន់។` · `សារនេះមិនសុំលុយមុន មិនសុំលេខកូដ ហើយគ្មាន link ឱ្យចុចទេ។`
5. scam · `អបអរសាទរ! អ្នកឈ្នះ iPhone មួយគ្រឿង។ បង់ថ្លៃដឹក $15 ថ្ងៃនេះ ដើម្បីទទួលរង្វាន់។` · `រង្វាន់ពិតមិនសុំលុយមុនទេ។ បង់ហើយ គេនឹងបាត់ ឬសុំថែមទៀត។`
6. scam · `ធ្វើការនៅផ្ទះ ចុច like វីដេអូ បាន $50 ក្នុងមួយថ្ងៃ។ ដាក់លុយកក់ $20 ដើម្បីចាប់ផ្តើម។` · `ការងារពិតបង់លុយឱ្យអ្នក មិនមែនអ្នកបង់លុយឱ្យគេទេ។`
7. scam · `សំបុត្រការខ្ញុំណាបង បើកមើលផង 👉 wedding-card.apk` · `ឯកសារ .apk ជាកម្មវិធី មិនមែនសំបុត្រការទេ។ វាអាចលួចលេខកូដពីទូរស័ព្ទរបស់អ្នក។`
8. real · `សូមជម្រាបមាតាបិតា សាលានឹងឈប់សម្រាកថ្ងៃច័ន្ទ ហើយចូលរៀនវិញថ្ងៃអង្គារ។` · `សារនេះគ្រាន់តែប្រាប់ព័ត៌មាន។ វាមិនសុំលុយ លេខកូដ ឬឱ្យចុចអ្វីទេ។`
9. scam · `ខ្ញុំផ្ទេរលុយច្រឡំចូលគណនីបង $300។ សូមបងផ្ទេរមកគណនីថ្មីនេះវិញផង បន្ទាន់ណា។` · `លុយនោះអាចជាលុយដែលគេបោកពីអ្នកដទៃ។ កុំផ្ទេរទៅវិញដោយខ្លួនឯង ឱ្យធនាគារដោះស្រាយ។`
10. scam · `ជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផងបង! ចុច link នេះ រួចបញ្ចូលលេខទូរស័ព្ទ និងលេខកូដ Telegram។` · `Link បោះឆ្នោតបែបនេះលួចគណនី Telegram។ កុំបញ្ចូលលេខកូដលើគេហទំព័រណាឡើយ។`
11. real · `សាខាធនាគារនឹងបិទនៅថ្ងៃបុណ្យជាតិ។ អ្នកនៅតែអាចប្រើកម្មវិធីធនាគារលើទូរស័ព្ទបានធម្មតា។` · `សារនេះមិនឱ្យអ្នកចុច link ផ្ញើលេខកូដ ឬផ្ទេរលុយទេ។`
12. scam · `នេះជានគរបាល។ គណនីរបស់អ្នកពាក់ព័ន្ធនឹងការលាងលុយ។ ផ្ទេរលុយមកគណនីពិនិត្យនេះ បើមិនចង់ឱ្យចាប់ខ្លួន។` · `នគរបាលមិនឱ្យផ្ទេរលុយតាមទូរស័ព្ទ ឬ Telegram ទេ។ ឈប់និយាយ ហើយតេទៅលេខ 117។`

- [ ] **Step 1: Failing tests:** every seed in 0..1000 gives a valid round as described; playing a round all right scores 5 and all wrong scores 0; every callback string is at most 64 bytes and parses back; broken payloads (`q:`, `q:999:9:9`, `q:1:0:9:x`) give nothing; no text says "safe"; every question has both languages; `quiz:4` shares, while `quiz:6` and `quiz:x` don't.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement; add `/quiz` to the command menus (km `ល្បែង៖ បោក ឬអត់?` / en `Quiz: scam or not?`), to the README commands and deep links, and a pointer to it on the `/scams` list.
- [ ] **Step 4:** Run all checks. Commit: `Add a "scam or not?" quiz`.
