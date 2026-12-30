# Family Guard

**Why:** the person being scammed is often a parent or grandparent who doesn't realise it, and the family finds out after the money is gone. `/guard` already warns the person. This also tells someone they trust, while there is still time to call.

**Words used here:** the *protected person* (Mum) has `/guard` on. The *helper* gets the alerts.

**Goals**
- The helper hears about a High risk message to the protected person at once, with the kind of scam and what to do.
- The protected person agrees first, always knows who is told, and can stop alone at any time.
- Setting it up takes one link and the `/guard` steps.

**Non-goals (first version):** alerts for Suspicious messages, automatic alerts about what the protected person sends the bot themselves (they can tap "Tell my family"), groups, calls, SMS, Facebook, secret chats, and the settings screenshot check (`/secure`, its own project afterwards).

**It fails if** a helper can read or guess someone's messages, if someone is watched without knowing it, or if a family believes the guard is on when it isn't.

## Approaches

- **Automatic alert through a saved link between two people (picked, owner's choice 2026-12-30).** Works even when the protected person doesn't see the danger. We must store who is linked to whom.
- A "Tell my family" button under the warning. Stores nothing, but depends on the person who is being fooled.
- Alerts in a family group. Easy to build, but everyone in the group sees it, which can embarrass people into turning it off.

## How it works

1. The helper sends `/family`, taps "Protect someone" and picks who it is: Mum, Dad, Grandma, Grandpa, Partner, Child, Friend, Other. There is no free text.
2. The bot gives a link (`?start=family_…`) that works once, for 24 hours.
3. The other person opens it. The bot shows the helper's Telegram name, what they will and won't see, and: "Only accept if you know this person and have talked to them about it." Buttons: Accept, No.
4. After Accept, both are told. If the guard isn't on, the bot shows the `/guard` steps, and the helper hears when it goes on.
5. When `/guard` warns the protected person about a High risk message, their warning ends with "Your family helper is told too, but never sees the message." Then each helper gets the alert:

```
🔴 Mum may be talking to a scammer
Kind: asks for a secret code
When: 2:14 PM (Cambodia time)

Call her now, before she pays or shares a code.

[ 📞 What to say ]   [ ✅ I talked to her ]
```

`/family` later shows both sides: who I help (label, whether the guard is on, when it last worked) and who helps me (their name), each with a Stop button.

## Easy for everyone

The owner's rule: ordinary people, including grandparents, must manage it without help from us.

- **Buttons, not typing.** The only command is `/family`, and it is also a button on the welcome and after `/guard` goes on.
- **One thing per screen,** in a few short lines, with one main button.
- **Sending the link is one tap:** a "Send to Mum" button opens Telegram's own share screen with a short message already written.
- **The hard part gets pictures.** Turning on Chat Automation is the step where people will give up, so it comes with a screenshot for iPhone or Android, with the place to tap marked. The helper gets the same steps, so they can do it together on a call.
- **"Try it" at the end.** Once the guard is on, a button sends both people a clearly marked practice alert, so they see what a real one looks like and know it arrives.
- **Every dead end says what to do next,** never only that something failed.
- **Tested on real people:** before release, someone older who hasn't seen it sets it up while we only watch. Where they stop, we fix the screen.

## Clean and professional

- **A small banner with Sen** at the three happy moments: the invite, the guard going on, and "Your family is connected". Yellow, Sen's current face, one short line, the same family as the start banner. Khmer and English versions.
- **None on alerts.** A scam alert is text only, so it arrives fast and nothing cute sits beside a danger.
- **The words are also in the message,** so nothing is lost if a picture doesn't load or someone uses a screen reader. If the picture can't be sent, the text goes alone.
- **Sent once per moment,** not again when someone changes a setting. Telegram keeps the picture after the first send, so it stays quick.
- **One style:** the same few emoji, short lines, and the same place for the main button on every screen.
- **Family card.** After Accept, the "Your family is connected" banner shows both people's Telegram photos in circles with Sen between them. Their names are in the message below, because drawing Khmer names correctly inside a picture needs extra tools.
- **No photo on the invite.** Anyone can copy a relative's photo, and it would make a scammer's invite look real. The invite shows the name and the warning; photos come only after Accept.
- **No photo, or it's hidden:** a coloured circle with a simple person icon. If the card can't be made, the plain banner is sent.
- Photos are read into memory to make the card and dropped. Only the two people get the card. The accept page says that their photo and name will be shown to each other.
- The owner sees each picture before it's used.

## With the other commands

| Command | How it fits |
|---|---|
| `/guard` | Once it's on, offers "Connect my family". Turning it off tells helpers after 10 minutes |
| `/check`, or anything sent to the bot | Stays private. On a High risk result, a protected person also gets a "Tell my family" button; only their tap sends an alert |
| "I was scammed" | The fixed steps come first, then the same "Tell my family" button |
| `/protect` | Groups stay separate and never alert the family. Going on gets a banner in the same style |
| `/scams` | "What to say" links to the card about that kind of scam |
| `/lang` | Family screens, alerts and banners follow each person's own language |
| `/privacy`, `/help`, the command menu | Explain and list `/family` |
| `/forget` | Deletes every family link too |
| `/quiz`, `/suggest`, `/start` | Work as today; the welcome gets a Family button |

## Every situation

### Setting up

| Situation | What happens |
|---|---|
| `/family` in a group | Asks them to send it in their own chat with the bot |
| No database on this server | Says Family Guard isn't available |
| Link expired, already used, or made up | "This link no longer works. Ask for a new one." |
| The helper opens their own link | Says to send it to the other person; the link stays usable |
| The wrong person accepts | The helper sees who accepted, with a Stop button |
| A scammer sends the link to a victim | The accept page warns them and names the sender. A helper is never alerted about their own messages |
| The practice alert | Says "Practice" at the top, and at most 3 a day can be sent |
| Already linked | Says so; nothing is doubled |
| Several children help one parent | Up to 3 helpers for a person |
| One person helps several | Up to 5 people for a helper |
| Two people protect each other | Allowed; two separate links |
| Accepted, but `/guard` never turned on | `/family` says "not on yet". One reminder to the protected person after a day, then none |
| `/guard` was already on | It counts as on from the next message or connection update |
| Can't find Chat Automation | The steps say to update Telegram first |

### When a scam arrives

| Situation | What happens |
|---|---|
| High risk | The protected person is warned first, then every helper |
| Suspicious, or an app that isn't High risk | Only the protected person is warned, as today |
| The same scammer keeps writing | One alert about that contact every 6 hours |
| Many scammers at once | At most 5 alerts a day for a person; the fifth says there may be more |
| The sender is one of the helpers | That helper isn't told; the others are |
| The warning can't reach the protected person | No alert either, so nobody is told behind their back. The next message tries again |
| The warning was wrong | Alerts say "may be". 👎 works as today |
| The helper and the protected person use different languages | Each gets their own |
| The helper is abroad | The time says "Cambodia time" |
| Telegram asks the bot to slow down | It waits and tries again, as other warnings do |
| The database is down | The protected person is still warned. Links read in the last 10 minutes still work; otherwise the alert is lost and the failure is logged without who |
| The bot restarts | Links stay. The alert limits start again, so one alert may repeat |
| They already paid or shared a code | "What to say" starts with calling the bank and gives the same fixed steps as the bot's own |

### Stopping and changes

| Situation | What happens |
|---|---|
| Either person taps Stop | It ends at once, and the other is told it stopped, not why |
| The guard is turned off | After 10 minutes, helpers are told once that it's off. If it's back on by then, nobody is told |
| No sign of the guard for 7 days | `/family` shows the last day it worked instead of "on" |
| Either person sends `/forget` | All their links are deleted, on both sides; the others are told it stopped |
| The helper blocks the bot | The link is deleted and the protected person is told |
| The protected person blocks the bot | The link is deleted and helpers are told it stopped |
| Saving a Stop fails | Alerts pause in memory, and the person is asked to try again |
| New phone number, same account | Keeps working |
| New Telegram account | Needs a new link |
| The protected person's account is stolen and the thief stops it | Helpers are told it stopped, and to call |
| A helper's account is stolen | The thief sees only kinds and times, never messages or contacts |
| Someone forces another person to accept | Every month the protected person is reminded who is told, with a Stop button |
| `HASH_SECRET` changes | Old links can't be read; they are dropped without a crash |

## What is stored

One new table for links and one for waiting invites:

- both people's Telegram IDs as the usual HMAC, to look a link up;
- both IDs encrypted (AES-GCM from `ring`, already a dependency, with a key derived from `HASH_SECRET`), because the bot must be able to write to them;
- the label, the date it started, whether the guard is on, and the last day it worked;
- for an invite, only a hash of its code, the helper, the label and when it expires.

Never stored: messages, names, photos, who sent a scam, or a history of alerts. Alert limits stay in memory. Names on the pages are asked from Telegram when shown.

This is the first time the bot keeps something that can lead back to a person, so `/privacy`, `/help`, the `/guard` texts, the README, the website (both languages) and the HMAC rule in `CLAUDE.md` change in the same release.

## Constraints

- Checks stay as they are: rules on our own server only, no AI and no outside services.
- An alert carries only the label, the kind of scam and the time. Never text, a link, a file name, or the sender.
- All texts are fixed Khmer and English pairs; the Khmer is written by Gemini and shown to the owner first. Nothing says "safe".
- Names go through `escape` and `inert`.

## Building order

1. Links in the database: invite, accept, stop, `/forget`, encryption.
2. `/family` and the accept page.
3. Alerts from `private.rs`, with their limits.
4. Guard on and off, the monthly reminder, blocked bots, and the other commands.
5. Texts, banners, setup pictures, the practice alert, privacy pages and website.
6. A try with the owner's own family and one older person before it's announced.

Every row above gets a test, except the last step and what only a phone can show.

## Calls made here, for the owner to correct

- The limits: 3 helpers, 5 people, 24 hours, 6 hours, 5 alerts a day, 10 minutes.
- Helpers are told when the guard goes off, so nobody trusts a guard that isn't there.
- "I talked to her" only marks the helper's own alert; other helpers don't see it yet.
- Left to the builder: exact English wording, table and function names.
- "Tell my family" goes to every helper, even if one of them is who the message was forwarded from. The bot does not compare them, and the person tapping sees who is in their family.
