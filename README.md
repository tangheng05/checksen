<a href="https://checksen.horizxon.tech"><img src="docs/images/banner.png" alt="CheckSen ឆែកសិន: check before you click or pay" width="100%"></a>

# CheckSen (ឆែកសិន)

[![Telegram](https://img.shields.io/badge/Telegram-@CheckSen__bot-0C8077?logo=telegram&logoColor=white)](https://t.me/CheckSen_bot)
[![Website](https://img.shields.io/badge/website-checksen.horizxon.tech-0E716B)](https://checksen.horizxon.tech)
[![CI](https://github.com/tangheng05/checksen/actions/workflows/ci.yml/badge.svg)](https://github.com/tangheng05/checksen/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-5CC4B8.svg)](LICENSE)

CheckSen is a free, open-source Telegram scam checker for Cambodia that doesn't keep your messages. It checks messages, links, KHQR codes, screenshots, voice messages and files for scam signs, and replies in Khmer or English with a risk level and the reasons behind it.

"ឆែកសិន" means "check first". Scams in Cambodia arrive on Telegram as fake bank support, edited KHQR codes, loan and job fees, and apps that steal SMS codes. CheckSen lets anyone forward the thing they're unsure about before they click, open or pay.

**Try it:** [t.me/CheckSen_bot](https://t.me/CheckSen_bot), nothing to install. The website has a [guide for every feature](https://checksen.horizxon.tech/guide), [thirteen common scams in Cambodia](https://checksen.horizxon.tech/scams) and [the price, limits and features](https://checksen.horizxon.tech/features).

> **Status:** live and free, but early. The rules are tuned against real Cambodian scam messages and keep improving.

<a href="https://checksen.horizxon.tech"><img src="docs/images/website.png" alt="The CheckSen website" width="100%"></a>

## Features

- **Check anything:** forward a message, link, KHQR code, screenshot, voice message, contact or file and get a risk level, the reasons and what to do next.
- **Khmer and English:** replies follow the language you write in, or the one you pick with `/lang`.
- **Looks inside apps and files:** what an Android app can do, programs hidden in archives and documents, and apps behind links, with antivirus lookups. Files up to 150 MB with a local Bot API server.
- **Guards groups:** `/protect` quietly watches a group with rules, AI and a virus scan, and warns about scams or deletes them.
- **Guards private chats:** `/guard` tells you when someone sends you a scam, using nothing outside CheckSen's server.
- **Guards your family:** with `/family`, a relative who agreed gets a helper who is told the kind of scam and the time, never the message.
- **Works in any chat:** type `@CheckSen_bot` and a message or link to get a short verdict you can send there.
- **Teaches:** `/scams` explains thirteen common scams, `/quiz` lets you practise and challenge a friend, and "📣 Warn my family" shares a ready-made warning.
- **Community reports:** what 3 people report is flagged for everyone, then reviewed.
- **Helps after a scam:** tell it "I already paid" and it says what to do first and how to report.
- **Listens:** `/suggest` sends an idea or problem to the team without your name.
- **Private by design:** messages aren't kept, and `/forget` deletes what is.
- **Tells its team when something breaks,** without any message, name or link.

## What it checks

| You send | It checks |
|---|---|
| **KHQR code** | Who it really pays, and whether the code is valid or was edited. Telegram login QRs are flagged. The text around the code is read by AI, like a screenshot |
| **Link** | Known bad sites, where it really leads, domain age, bank and government lookalikes, app downloads, fake logins, pages that use a bank's name to ask for a PIN, code or card, and "paste this command" pages. On a site it doesn't know, the page's text is read by AI if it asks for something, like a password, ID or payment |
| **Text** | Khmer and English scam patterns: OTP requests, fees, threats, fake jobs and loans, paid "tasks" that need your money first, account theft, remote-control apps and more |
| **Screenshot** | Its text, read by AI, plus QR codes and caption |
| **Voice or audio** | What is said, up to 2 minutes and 5 MB |
| **File** | Its real type, disguised names, programs hidden in archives and documents, Android app permissions, macros, scripts and fake login pages, plus antivirus lookups when set up |
| **Number or username** | Typed, asked about or shared as a contact card: whether it was reported, or is a listed bank or telco hotline |
| **Sender** | Accounts named like a bank or Telegram, and official channels |
| **Private chats you connect** | What others send you there, using only CheckSen's own server (see below) |
| **Question about scams** | A short answer that AI writes from reviewed facts and code checks before sending. It says that AI wrote it |
| **"I already paid" or "I opened it"** | A fixed, reviewed answer: what to do and how to report |

Numbers, usernames and sites that 3 people report are flagged for everyone, then reviewed. When a message names a listed bank or telco, the reply adds its official contact.

### Commands

| Command | What it does |
|---|---|
| `/check <text or link>` | Checks the text after it; in a group, `/check` in reply to a message checks that message |
| `/scams` | A guide to thirteen common scams and what to do |
| `/quiz` | "Scam or not?": five messages to judge, and a score to challenge a friend with |
| `/guard` | How to let the bot watch your private chats (see below) |
| `/family` | Protect a relative: you're told when `/guard` finds a High risk message for them (see below) |
| `/lang` | Switches replies between Khmer and English (`/lang km`, `/lang en`) |
| `/suggest <text>` | Sends an idea or problem to the team after you confirm it, without your name |
| `/forget` | Deletes your reports, ratings, suggestions, shared messages, family links and saved language |
| `/help` | How to use the bot, on one short page |
| `/privacy` | What the bot keeps and who can see it |
| `/protect`, `/unprotect` | Group admins: quiet checks for the group (see below) |

Deep links open an answer directly: `t.me/CheckSen_bot?start=` followed by `report`, `codes`, `privacy`, `scams`, `quiz`, `guard` or `help`.

### Risk levels

| Level | Meaning |
|---|---|
| 🔴 ហានិភ័យខ្ពស់ (High risk) | Clear scam signs. Don't pay, and don't share any code. |
| 🟠 គួរឱ្យសង្ស័យ (Suspicious) | Some warning signs. Check through an official number or app first. |
| ⚪ មិនទាន់រកឃើញសញ្ញាបោកប្រាស់ទេ (No scam signs found yet) | No known tricks found. For files: no signs of danger found yet. |
| ❔ មិនអាចពិនិត្យបាន (Can't check) | The image was unclear, or the bot couldn't look inside the file. |

The bot never says anything is "safe". Replies about payments remind you to check the recipient's name in your own bank app before paying.

### In groups

The bot replies when someone mentions it, replies to it, or sends `/check` in reply to a message.

With `/protect`, it quietly checks every message and only speaks up when something is High risk, or Suspicious with an app, a program, or a contact or account to pay. Text and pictures that might be a scam (forwarded, or with a link, a contact, an amount of money or a warning sign) are also read by AI, up to 100 AI checks a day for one group and 300 for all groups together; after that the rules check alone. The bot tells the group that AI is used, and `/protect noai` turns it off. Voice messages are never sent, and nothing goes to VirusTotal, though a virus it named for someone who asked is recognised. It checks up to 600 messages an hour, apps, programs and archives up to the bot's full file limit, and other files over 20 MB only by name and type. `/protect delete` also deletes High risk messages, but never because of AI alone, if the bot has the "Delete messages" right; `/protect warn` goes back to warnings only.

### In your private chats

Send `/guard` for the steps: in Telegram, open Settings → Chat Automation, add the bot and choose which chats it may check. It needs no permissions. When someone sends you something High risk there, an Android app, or something Suspicious with a contact or account to pay, the bot tells you in your own chat with it, and for High risk also your family helpers, if you have any. It never writes, edits, deletes or marks anything as read in the other chat.

The other person never agreed to be checked, so these checks use nothing outside the server: no AI, VirusTotal, MalwareBazaar, Safe Browsing or URLhaus, and no link is opened. That means less is caught than when you forward a message yourself, and text in pictures and voice messages aren't read. A virus already found for someone who asked is recognised, since nothing is sent for that. Apps, programs and archives are checked up to the bot's full file limit, and other files over 20 MB only by name, type and caption. It checks up to 1,000 messages an hour for each person who connects it, 200 from the same contact, and warns at most 3 times an hour about one contact, plus 3 more for messages that are High risk. When the only sign is an account named like a bank, it warns once a day.

### For your family

Send `/family`, choose who you want to protect and send them the link. They see who asks, and nothing happens until they accept. They then get short steps with buttons to turn on `/guard`, and another that asks you to call and help. Once their `/guard` is on and finds a High risk message, you get an alert with the kind of scam and the time, plus what to say when you call. You never see the message or who sent it.

One person can have 3 helpers and one helper can protect 5 people. An alert comes at most once in 6 hours for the same sender and 5 times a day. Helpers are told when the guard goes on or off, `/family` lists who hasn't accepted yet and can delete their link, either person can stop at any time, and the protected person is reminded every month who their helpers are.

### In any chat

Type `@CheckSen_bot` and a message or link to get a short verdict you can send there. It uses the rules, reports and lists of dangerous sites, and never opens links.

A High risk reply in your own chat can have a "📣 Warn my family" button. It lets you pick a chat and writes a short warning about that kind of scam there for you to send, with nothing from your message.

The bot can also answer when someone replies to a message with `@CheckSen_bot` in a chat it isn't in. That is built but **not available on @CheckSen_bot yet**, because Telegram's Guest Mode needs a username from Fragment. Once it's on, such a message is checked like one sent to the bot, so it may go to the AI, and everyone in the chat sees the answer. It won't work in secret chats or chats that block copying.

## How it works

```mermaid
flowchart LR
    M[Forwarded message] --> R[Rules: KHQR, text, links, files, senders, reports]
    M -->|files| AV[ClamAV, VirusTotal, MalwareBazaar]
    M -->|links| BL[Safe Browsing, URLhaus]
    AV -->|match: High risk| V
    BL -->|match: High risk| V
    R -->|High risk| V[Verdict]
    R -->|unsure| AI[Gemini: category only]
    AI --> V
    V --> T[Fixed Khmer / English reply]
```

- **Rules come first:** KHQR parsing and checksum validation (via [khqr-rs](https://github.com/tangheng05/khqr-rs)), domain age and lookalike checks, scam-wording rules, and file inspection.
- **The AI is advisory.** For a check it returns only a scam category and what the person wants (check, ask, get help), never free text. It can't raise a verdict to High risk without citing a signal the rules found, and low-confidence answers are dropped.
- **AI writes only answers to typed questions,** in someone's own chat with the bot and after the checks. It gets reviewed facts to answer from, and code drops an answer with a link, username, phone number or price, one that calls something safe or not a scam, one that asks for a code or money, or one in the wrong language. Then, or when AI is busy or over a limit, the fixed answer is sent. It never changes a risk level, and people who were already scammed always get the fixed steps.
- **Known threats are looked up.** Files are scanned by ClamAV on the server, and their SHA-256 is checked with VirusTotal and MalwareBazaar; links are checked with Google Safe Browsing and URLhaus. Any match is High risk on its own. A virus found this way is remembered for 7 days, so every kind of check warns about the same file at once; ClamAV scans every other file again each time. Other apps signed with the same key as a virus are High risk too; the whole signature is checked first, so a copied one can't blame someone else.
- **Files are read in memory, never run.** Links inside them are checked but never visited, so one-time links aren't used up. An app or program behind a link someone asks about is downloaded and checked the same way.

## How well it works

Every change is scored in CI against labelled real-world messages. Recall is the share of scams caught; false positives are genuine messages wrongly flagged.

| Benchmark | Rules only | Rules + Gemini |
|---|---|---|
| v1: 87 real messages, mostly English | 87.0% recall, 0% FP | 95.7% recall, 7.3% FP |
| v2: 162 real Khmer messages | 85.3% recall, 1.6% FP | 100% recall, 4.7% FP |
| links: 77 lookalike, 44 official domains | 96.1% caught, 0% FP | no AI |

Data, labels and how they were collected are in [`evals/`](evals/README.md). A pull request that lowers recall or raises false positives fails CI.

## Privacy

| Data | What happens |
|---|---|
| Messages, images, audio, contact cards | Checked in memory, never saved. Replies are cached for an hour under a hash of the content. A message someone tags `@CheckSen_bot` on in any chat is treated the same, and nothing about that person or chat is saved |
| AI | When on, text, pictures (screenshots and photos with a QR code), voice messages, short audio files and the text of a page behind a link you send go to Gemini's free tier, which Google may use to improve its products, so `/privacy` asks you to hide account numbers first. `GEMINI_PAID=true`, Claude, or `AI_MODE=off` avoid that; `/privacy` always describes the mode actually running. With `BACKUP_AI_KEY`, text and pictures someone asks about go to a second company when the first AI fails, and questions typed to the bot go there as well, with its last result and answers; `/privacy` says so too. The last 3 questions and answers stay in memory for 30 minutes, or until `/forget`. A picture where the bot finds a Telegram login QR is never sent |
| Private chats you connect | With `/guard`, messages from others are checked only on the server: they never go to AI or outside services, and aren't saved. Only if someone tags `@CheckSen_bot` in that chat can the tagged message go to AI. ClamAV is used only if it runs on the same server. What the buttons under a warning would report or rate stays in memory for up to a day, and is saved only if you tap them. Who connected the bot stays in memory for an hour, and hashed counts and marks of who was warned about whom for up to a day |
| Family links | `/family` saves both people's Telegram IDs, encrypted with a key made from `HASH_SECRET`, and their keyed hashes, because the bot has to write to both. Also the label (such as Mum), when it started, when each was last reminded, whether the guard is on and the last day it worked. Until either person taps Stop, blocks the bot or sends `/forget`. An invite is saved for 24 hours, with only a hash of its code. Names and profile photos are asked from Telegram, shown only to the two of them and never saved, and neither are alerts |
| Links | Sent to Safe Browsing and URLhaus when configured; links found in files go without their query string. Unknown sites are opened to see where they lead and read the title, but the real sites of banks, wallets, email and sign-in services it knows get no request at all. A site's name is looked up in domain registries to see how old it is. Quiet group checks do this too. If a link you send, or a plain link on its page, leads to an app or program, the bot may download it (up to 60 MB) into memory, check it like a file you send, and drop it. The page's text can go to the AI, without its address, for one link per check. Neither the download nor the AI happens in quiet group checks, private chats you connect, inline mode, or for links found in files. Apps behind links in QR codes, pictures and voice messages aren't downloaded either |
| Files | Downloaded into memory and discarded. A local Bot API server saves each file to its disk first: the bot deletes it once read, and every hour clears any left there for over an hour. After a restart it clears a folder once it has read a file from it, so a file left by a crash can stay until then. If a file can't be deleted, private chat checks stop fetching files until one can be. ClamAV runs on the same server; VirusTotal and MalwareBazaar get only the SHA-256. What they say is remembered in memory under a keyed hash of the file: 7 days for a virus, an hour for anything else. When 10 or more engines call an Android app a virus, the fingerprint of the key it was signed with is saved for a year, with nothing about who sent it |
| Reports | When you tap "No" on a KHQR check or "🚩 Report as a scam", stored against the account, number, username or site, linked to a keyed hash of your Telegram ID, until you send `/forget`. Shown only after 3 people report it |
| 👍 / 👎 | Saves the level, rules version and signal names under the same hash until you send `/forget`, never the message |
| Shared messages | Only if you tap Share after 👎. Our team can read it. Deleted from the bot after 30 days or when you send `/forget`. The team may keep a copy to fix the bot, and its text may join the public test messages with personal details removed; `/forget` doesn't delete those |
| Suggestions | What you send with `/suggest` goes to our team's private Telegram group after you tap Send, without your name or ID. The bot saves only where it is there, under the same hash, and removes it after 30 days or when you send `/forget`. At most 3 a day |
| Protected groups | `/protect` saves the group's chat ID and whether to delete scams, until `/unprotect` |
| Counts | Checks per day by type, level and scam kind. No message, no person |
| Language | The language you choose with `/lang` or write to the bot in privately, saved under a keyed hash of your Telegram ID and deleted 30 days after it last changed, or once you have no family link if that is later. Group members' languages stay in memory only |

`/forget` deletes every report, rating, suggestion, shared message, family link and saved language linked to you, but not copies the team already made of a shared message.

## Quickstart

Requirements: Rust 1.96 or newer and a bot token from [@BotFather](https://t.me/BotFather).

```sh
cp .env.example .env                 # fill in the values below
docker compose up -d postgres        # optional, only for reports
cargo run --release --bin checksen
```

Some features need a switch in [@BotFather](https://t.me/BotFather). Restart the bot after changing one.

| Switch | Needed for |
|---|---|
| Secretary Mode | `/guard` in private chats |
| Guest Mode | Tagging the bot in chats it isn't in. BotFather only allows it for a bot with a Fragment username |
| Inline mode (`/setinline`) | Typing `@CheckSen_bot` in any chat |

In groups, make the bot an admin so it sees every message, with the "Delete messages" right for `/protect delete`.

For systemd, ClamAV, crash messages and files up to 150 MB, see [docs/self-hosting.md](docs/self-hosting.md).

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `TELOXIDE_TOKEN` | yes | Telegram bot token |
| `GEMINI_API_KEY` | recommended | AI text checks and reading the text in pictures, free tier from [Google AI Studio](https://aistudio.google.com/apikey) |
| `GEMINI_MODEL` | | Model, or a comma-separated list tried in order (default `gemini-3.5-flash-lite,gemini-3.1-flash-lite`). Use one model for `eval --llm` |
| `GEMINI_PAID` | | `true` if the key is on a paid account, which doesn't train on input |
| `ANTHROPIC_API_KEY` | | Use Claude instead of Gemini for text checks |
| `BACKUP_AI_KEY`, `BACKUP_AI_URL`, `BACKUP_AI_MODEL`, `BACKUP_AI_PRICES` | | A paid AI, only for people who ask (not quiet group checks): it answers typed questions, at most 40 a day and $3 a month, and checks messages when the first AI is out of quota or fails, at most 100 a day. $5 a month for both together. Needs `DATABASE_URL` |
| `AI_MODE` | | `off` keeps every message away from AI services. Use `off` or a paid tier for sensitive deployments |
| `DATABASE_URL` | | Postgres for reports; migrations run on start |
| `HASH_SECRET` | with `DATABASE_URL` | At least 32 random characters, used to hash reporter IDs |
| `ADMIN_IDS` | | Telegram user IDs who get `/review`, `/export`, `/stats` and the weekly numbers. In a group, `/alerts` gives them its id for `TEAM_GROUP`; in the team group, what is wrong now and how much of each daily limit is used |
| `ALERT_CHANNEL` | | Channel where reviewers can post the weekly numbers with one tap. If it is public (`@name`), people are invited to it after their first 👍 and after a quiz |
| `TEAM_GROUP` | | Chat id of the team's private group with the bot in it. It is told when something breaks, a daily limit is nearly used up or someone floods the bot: only what, since when and how often, never a message, name, id or link. With `DATABASE_URL`, what people send with `/suggest` goes there too |
| `SAFE_BROWSING_API_KEY` | | [Google Safe Browsing](https://developers.google.com/safe-browsing/v4/get-started) for links |
| `ABUSECH_AUTH_KEY` | | [abuse.ch](https://auth.abuse.ch/) key for URLhaus and MalwareBazaar (at most 5,000 lookups a day) |
| `CLAMD_ADDRESS` | | ClamAV socket path or `host:port` |
| `VIRUSTOTAL_API_KEY` | | [VirusTotal](https://www.virustotal.com/gui/my-apikey) fingerprint lookups (500 a day) |
| `TELEGRAM_API_URL` | | [Local Bot API server](docs/self-hosting.md#files-up-to-150-mb), raising the file limit from 20 MB to 150 MB |

## Development

```sh
cargo test                           # DB tests skip unless TEST_DATABASE_URL is set
cargo run --bin eval                 # rules-only benchmark, fails if worse than evals/baseline.json
cargo run --bin eval -- --llm gemini # the same benchmark with the AI classifier
```

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and the benchmark.

The website in `web/` is built with Astro, with English at `/` and Khmer at `/km`. The walkthroughs live in `web/src/text/guide.js`. Run it with `cd web && npm install && npm run dev`; on Vercel, set the Root Directory to `web`. `npm run icons` redraws the icons.

## Known limitations

- **Videos** aren't checked, only their caption, and neither are audio files over 2 minutes or 5 MB. Without AI, voice messages and audio files aren't listened to either; the bot asks for a screenshot or the text instead.
- **Phone numbers** can only be checked against reports and the few official numbers listed, so an unreported number says nothing about who's behind it.
- **Some files can't be read inside:** locked files, formats like bz2 or xz, and words in a PDF's pictures. The bot says so.
- **Some apps behind links can't be fetched:** when a page builds the download with JavaScript, the file is over 60 MB or too slow, or a daily limit is reached. The bot then judges the link alone.
- **Antivirus only knows known malware,** so a clean file result still says to only open files from people you trust.
- **Official contacts** cover four institutions so far, so the bot never calls a number unofficial.
- **Planned:** webhooks and Google Web Risk.

## License

MIT. See [LICENSE](LICENSE).
