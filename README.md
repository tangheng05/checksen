<a href="https://checksen.horizxon.tech"><img src="docs/images/banner.png" alt="CheckSen ឆែកសិន: check before you click or pay" width="100%"></a>

# CheckSen (ឆែកសិន)

[![Telegram](https://img.shields.io/badge/Telegram-@CheckSen__bot-0E716B?logo=telegram&logoColor=white)](https://t.me/CheckSen_bot)
[![Website](https://img.shields.io/badge/website-checksen.horizxon.tech-0E716B)](https://checksen.horizxon.tech)
[![CI](https://github.com/tangheng05/checksen/actions/workflows/ci.yml/badge.svg)](https://github.com/tangheng05/checksen/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-5CC4B8.svg)](LICENSE)

A free Telegram bot that checks messages, links, KHQR codes, screenshots, voice messages and files for scam signs, and replies in Khmer or English with a risk level and the reasons behind it.

"ឆែកសិន" means "check first". Scams in Cambodia arrive on Telegram as fake bank support, edited KHQR codes, loan and job fees, and apps that steal SMS codes. CheckSen lets anyone forward the thing they're unsure about before they click, open or pay.

**Try it:** [t.me/CheckSen_bot](https://t.me/CheckSen_bot), nothing to install. The [website](https://checksen.horizxon.tech) shows example replies.

> **Status:** live and free, but early. The rules are tuned against real Cambodian scam messages and keep improving.

<a href="https://checksen.horizxon.tech"><img src="docs/images/website.png" alt="The CheckSen website" width="100%"></a>

## What it checks

| You send | It checks |
|---|---|
| **KHQR code** | Who it really pays (name, account, bank, amount), and whether it is valid KHQR or was edited |
| **Link** | Known phishing and malware lists, redirects, domain age, lookalikes of bank and government domains, app downloads, and password fields on unknown sites |
| **Text** | Khmer and English scam patterns: OTP requests, upfront fees, account-freeze and police threats, scam-compound job ads, romance and charity scams, extortion, gambling ads, fake bank support accounts |
| **Screenshot** | The text in it, read by AI and checked like a message, plus any QR codes and caption |
| **Voice message or audio file** | What is said (Khmer or English, up to 2 minutes and 5 MB; mp3, m4a, ogg or wav), checked like a message; the reply shows what it heard |
| **File** | Its real type, disguised names, programs inside archives, Android app permissions, macros, PDF scripts and fake login pages, plus antivirus lookups when set up |
| **Shared contact** | Its phone number: whether people reported it, and whether it is a listed bank or telco hotline. The name on the card is never shown or kept |
| **Reported contact** | Phone numbers, usernames and sites that 3 people reported with "🚩 Report as a scam"; reviewers confirm or clear each one |
| **Sender** | Personal accounts named like a bank or Telegram, official channels, and messages from Telegram's own account |
| **Question, or "I already paid"** | A fixed, reviewed answer: what to do now, how to report, and whether banks ever ask for codes |

When a flagged message names a bank or telco, the reply adds its official contact, copied from its own website (so far Wing, ACLEDA, Canadia Bank and Smart).

### Commands

| Command | What it does |
|---|---|
| `/check <text or link>` | Checks the text after it; in a group, `/check` in reply to a message checks that message |
| `/scams` | A guide to nine common scams: how each goes, how to spot it, what to do, and where to report |
| `/lang` | Switches replies between Khmer and English (`/lang km`, `/lang en`) |
| `/forget` | Deletes your reports, ratings, shared messages and saved language |
| `/help` | How to use the bot and what it keeps |
| `/protect`, `/unprotect` | Group admins: quiet checks for the group (see below) |

Deep links open an answer directly: `t.me/CheckSen_bot?start=` followed by `report`, `codes`, `privacy`, `scams` or `help`.

### Risk levels

| Level | Meaning |
|---|---|
| 🔴 ហានិភ័យខ្ពស់ (High risk) | Clear scam signs. Don't pay, and don't share any code. |
| 🟠 គួរឱ្យសង្ស័យ (Suspicious) | Some warning signs. Check through an official number or app first. |
| ⚪ មិនទាន់រកឃើញសញ្ញាបោកប្រាស់ទេ (No scam signs found yet) | No known tricks found. For files: no signs of danger found yet. |
| ❔ មិនអាចពិនិត្យបាន (Can't tell) | The image was unclear or couldn't be read. |

The bot never says anything is "safe". Replies about payments remind you to check the recipient's name in your own bank app before paying.

### In groups

The bot replies when someone mentions @CheckSen_bot, replies to it, or sends `/check` in reply to a message.

A group admin can also send `/protect`. The bot then quietly checks every message, link, KHQR photo and file, and only speaks up when something is High risk, or Suspicious with a contact or account to pay. On the benchmarks that rule warned on none of the 209 genuine messages. Protected groups never reach the AI or VirusTotal, are capped at 200 checks an hour, and need the bot as an admin with no special rights. `/unprotect` turns it off.

`/protect delete` also deletes High risk messages (never Suspicious ones) and posts the warning saying it removed one; it needs the bot to be an admin with the "Delete messages" right, and without it the bot only warns. `/protect warn` goes back to warning only.

### In any chat

Type `@CheckSen_bot` and then a message or link in any chat to get a short verdict you can send there: the level, one line on why, and what to do. It uses the rules and reports only: no AI, no file lookups, links aren't opened, and a QR's payee is never shown. Inline mode has to be turned on for the bot in [@BotFather](https://t.me/BotFather) with `/setinline`.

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
- **The AI is advisory.** It returns only a scam category and what the person wants (check, ask, get help), never free text. It can't raise a verdict to High risk without citing a signal the rules found, and low-confidence answers are dropped.
- **Known threats are looked up.** Files are scanned by ClamAV on the server, and their SHA-256 is checked with VirusTotal and MalwareBazaar; links are checked with Google Safe Browsing and URLhaus. Any match is High risk on its own.
- **Files are read, not opened.** Type, archive contents, app permissions, macros, PDF actions and HTML forms are read in memory. Links inside files are checked by name and reputation but never visited, so one-time links aren't used up.

## How well it works

Every change is scored in CI against labelled real-world messages. Recall is the share of scams caught; false positives are genuine messages wrongly flagged.

| Benchmark | Rules only | Rules + Gemini (rules v8) |
|---|---|---|
| v1: 87 real messages, mostly English | 82.6% recall, 0% FP | 97.8% recall, 7.3% FP |
| v2: 162 real Khmer messages | 82.4% recall, 3.1% FP | 97.1% recall, 3.9% FP |
| links: 77 lookalike, 44 official domains | 96.1% caught, 0% FP | no AI |

Data, labels and how they were collected are in [`evals/`](evals/README.md). A pull request that lowers recall or raises false positives fails CI.

## Privacy

| Data | What happens |
|---|---|
| Messages, images, audio, contact cards | Checked in memory, never saved. Replies are cached for an hour under a hash of the content |
| AI | When on, text, screenshots, voice messages and short audio files go to Gemini's free tier, which Google may use to improve its products, so `/help` asks you to hide account numbers first. `GEMINI_PAID=true`, Claude, or `AI_MODE=off` avoid that; `/help` always describes the mode actually running |
| Links | Sent to Safe Browsing and URLhaus when configured; links found in files go without their query string. Unknown sites are opened once to read the title; well-known services never are |
| Files | Downloaded into memory and discarded. ClamAV runs on the same server; VirusTotal and MalwareBazaar get only the SHA-256 |
| Reports | When you tap "No" on a KHQR check or "🚩 Report as a scam", stored against the account, number, username or site, linked to a keyed hash of your Telegram ID. Shown only after 3 people report it |
| 👍 / 👎 | Saves the level, rules version and signal names, never the message |
| Shared messages | Only if you tap Share after 👎. Kept 30 days at most, seen only by reviewers |
| Counts | Checks per day by type, level and scam kind. No message, no person |
| Language | The language you choose with `/lang` or write to the bot in privately, saved under a keyed hash of your Telegram ID and deleted 30 days after it last changed. Group members' languages stay in memory only |

`/forget` deletes every report, rating, shared message and saved language linked to you.

## Quickstart

Requirements: Rust 1.96 or newer and a bot token from [@BotFather](https://t.me/BotFather).

```sh
cp .env.example .env                 # fill in the values below
docker compose up -d postgres        # optional, only for reports
cargo run --release --bin checksen
```

For systemd, ClamAV and files up to 100 MB, see [docs/self-hosting.md](docs/self-hosting.md).

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `TELOXIDE_TOKEN` | yes | Telegram bot token |
| `GEMINI_API_KEY` | recommended | AI text checks and screenshot reading, free tier from [Google AI Studio](https://aistudio.google.com/apikey) |
| `GEMINI_MODEL` | | Model, or a comma-separated list tried in order (default `gemini-3.5-flash-lite,gemini-3.1-flash-lite`). Use one model for `eval --llm` |
| `GEMINI_PAID` | | `true` if the key is on a paid account, which doesn't train on input |
| `ANTHROPIC_API_KEY` | | Use Claude instead of Gemini for text checks |
| `AI_MODE` | | `off` keeps every message away from AI services. Use `off` or a paid tier for sensitive deployments |
| `DATABASE_URL` | | Postgres for reports; migrations run on start |
| `HASH_SECRET` | with `DATABASE_URL` | At least 32 random characters, used to hash reporter IDs |
| `ADMIN_IDS` | | Telegram user IDs who get `/review`, `/export`, `/stats` and the weekly numbers |
| `ALERT_CHANNEL` | | Channel where reviewers can post the weekly numbers with one tap |
| `SAFE_BROWSING_API_KEY` | | [Google Safe Browsing](https://developers.google.com/safe-browsing/v4/get-started) for links |
| `ABUSECH_AUTH_KEY` | | [abuse.ch](https://auth.abuse.ch/) key for URLhaus and MalwareBazaar (at most 5,000 lookups a day) |
| `CLAMD_ADDRESS` | | ClamAV socket path or `host:port` |
| `VIRUSTOTAL_API_KEY` | | [VirusTotal](https://www.virustotal.com/gui/my-apikey) fingerprint lookups (500 a day) |
| `TELEGRAM_API_URL` | | [Local Bot API server](docs/self-hosting.md#files-up-to-100-mb), raising the file limit from 20 MB to 100 MB |

## Development

```sh
cargo test                           # DB tests skip unless TEST_DATABASE_URL is set
cargo run --bin eval                 # rules-only benchmark, fails if worse than evals/baseline.json
cargo run --bin eval -- --llm gemini # the same benchmark with the AI classifier
```

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and the benchmark.

The website in `web/` is static, with Khmer at `/` and English at `/en`. Preview it with `python3 -m http.server -d web`; on Vercel, set the Root Directory to `web` and the preset to Other.

## Known limitations

- **Videos** aren't checked, only their caption, and neither are audio files over 2 minutes or 5 MB. Without AI, voice messages and audio files aren't listened to either; the bot asks for a screenshot or the text instead.
- **Phone numbers** can only be checked against reports and the few official numbers listed, so an unreported number says nothing about who's behind it.
- **Antivirus only knows known malware,** so a clean file result still says to only open files from people you trust.
- **Official contacts** cover four institutions so far, so the bot never calls a number unofficial.
- **Planned:** webhooks and Google Web Risk.

## License

MIT. See [LICENSE](LICENSE).
