//! What `/family` says. Names are other people's choice, so each goes through `shown_name`.

use chrono::{DateTime, FixedOffset, NaiveDate, Utc};

use super::{Lang, Scam, Text, escape, shown_name, text, visible};

/// Who the protected person is to their helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Mum,
    Dad,
    Grandma,
    Grandpa,
    Partner,
    Child,
    Friend,
    Other,
}

impl Label {
    pub const ALL: [Self; 8] = [
        Self::Mum,
        Self::Dad,
        Self::Grandma,
        Self::Grandpa,
        Self::Partner,
        Self::Child,
        Self::Friend,
        Self::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mum => "mum",
            Self::Dad => "dad",
            Self::Grandma => "grandma",
            Self::Grandpa => "grandpa",
            Self::Partner => "partner",
            Self::Child => "child",
            Self::Friend => "friend",
            Self::Other => "other",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|label| label.as_str() == value)
    }

    pub fn button(self, lang: Lang) -> &'static str {
        match self {
            Self::Mum => lang.pick("👩 ម៉ាក់", "👩 Mum"),
            Self::Dad => lang.pick("👨 ប៉ា", "👨 Dad"),
            Self::Grandma => lang.pick("👵 យាយ", "👵 Grandma"),
            Self::Grandpa => lang.pick("👴 តា", "👴 Grandpa"),
            Self::Partner => lang.pick("❤️ ប្តី ឬប្រពន្ធ", "❤️ My partner"),
            Self::Child => lang.pick("🧒 កូន", "🧒 My child"),
            Self::Friend => lang.pick("🙂 មិត្តភក្តិ", "🙂 A friend"),
            Self::Other => lang.pick("👤 អ្នកផ្សេង", "👤 Someone else"),
        }
    }

    /// Inside a sentence.
    pub fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::Mum => lang.pick("ម៉ាក់", "Mum"),
            Self::Dad => lang.pick("ប៉ា", "Dad"),
            Self::Grandma => lang.pick("យាយ", "Grandma"),
            Self::Grandpa => lang.pick("តា", "Grandpa"),
            Self::Partner => lang.pick("ប្តី ឬប្រពន្ធរបស់អ្នក", "your partner"),
            Self::Child => lang.pick("កូនរបស់អ្នក", "your child"),
            Self::Friend => lang.pick("មិត្តរបស់អ្នក", "your friend"),
            Self::Other => lang.pick("គាត់", "this person"),
        }
    }
}

pub const BUTTON: Text = text("👨‍👩‍👧 ការពារគ្រួសារ", "👨‍👩‍👧 Protect my family");
pub const PROTECT_BUTTON: Text = text("🛡 ការពារនរណាម្នាក់", "🛡 Protect someone");
pub const ACCEPT_BUTTON: Text = text("✅ យល់ព្រម", "✅ Accept");
pub const DECLINE_BUTTON: Text = text("ទេ", "No");
pub const STOP_BUTTON: Text = text("✖️ ឈប់", "✖️ Stop");

const HOW_IT_WORKS: Text = text(
    "👨‍👩‍👧 <b>ការពារមនុស្សដែលអ្នកស្រលាញ់</b>\n🔔 បើមានអ្នកបោកប្រាស់ផ្ញើសារទៅគាត់តាម Telegram ខ្ញុំប្រាប់អ្នកដែរ ឱ្យតេទៅគាត់ទាន់ពេល\n🙈 អ្នកឃើញតែប្រភេទបោកប្រាស់ និងម៉ោង មិនឃើញសារគាត់ទេ\n✅ គាត់ត្រូវយល់ព្រមសិន ហើយអាចឈប់ពេលណាក៏បាន",
    "👨‍👩‍👧 <b>Protect someone you love</b>\n🔔 If a scammer writes to them on Telegram, I'll tell you too, so you can call them in time\n🙈 You only see the kind of scam and the time, never their messages\n✅ They have to agree first, and can stop at any time",
);
pub const WHO: Text = text("អ្នកចង់ការពារអ្នកណា?", "Who do you want to protect?");
pub const IN_GROUP: Text = text(
    "សូមផ្ញើ /family មកខ្ញុំក្នុង chat ផ្ទាល់ (@CheckSen_bot)។",
    "Send me /family in our own chat (@CheckSen_bot).",
);
pub const OFF: Text = text(
    "ពេលនេះមិនអាចប្រើការពារគ្រួសារបានទេ។",
    "Family Guard isn't available right now.",
);
pub const FAILED: Text = text(
    "អម្បាញ់មិញមិនបានទេ។ សូមចាំបន្តិចសាកម្តងទៀត។",
    "That didn't work just now. Please try again in a moment.",
);
pub const GONE: Text = text(
    "Link នេះប្រើលែងបានហើយ។ សូមសុំ link ថ្មីពីគាត់។",
    "This link no longer works. Ask them for a new one.",
);
pub const OWN: Text = text(
    "នេះជា link របស់អ្នកផ្ទាល់។ សូមផ្ញើឱ្យអ្នកដែលអ្នកចង់ការពារ។ នៅប្រើបានដដែល។",
    "This is your own link. Send it to the person you want to protect. It still works.",
);
pub const ALREADY: Text = text(
    "មានឈ្មោះគាត់រួចហើយ។ ចុច /family ដើម្បីមើល។",
    "You two are already connected. Tap /family to see it.",
);
pub const TOO_MANY_HELPERS: Text = text(
    "មានអ្នកជួយ ៣ នាក់ហើយ។ សូមចុច /family រួចឈប់ឱ្យម្នាក់ជួយសិន។",
    "You already have 3 helpers. Tap /family and stop one of them first.",
);
/// To the person accepting.
pub const HELPER_IS_FULL: Text = text(
    "គាត់កំពុងជួយ ៥ នាក់ហើយ។ សូមប្រាប់គាត់ឱ្យឈប់ជួយម្នាក់សិន។",
    "They already help 5 people. Ask them to stop one of them first.",
);
/// To the helper.
pub const TOO_MANY_PEOPLE: Text = text(
    "អ្នកកំពុងជួយ ៥ នាក់ហើយ។ សូមឈប់ជួយម្នាក់សិន ទើបថែមបាន។",
    "You already help 5 people. Stop one of them first to add someone.",
);
pub const DECLINED: Text = text(
    "មិនអីទេ។ ខ្ញុំមិនបានធ្វើអ្វីទេ ហើយក៏មិនបានប្រាប់គាត់ដែរ។",
    "That's fine. Nothing was connected, and I didn't tell them.",
);
pub const NOT_ACTIVE: Text = text("មួយនេះឈប់រួចហើយ។", "This is no longer active.");
pub const STOPPED: Text = text(
    "✖️ ឈប់ហើយ។ ខ្ញុំប្រាប់គាត់ថាឈប់ហើយ តែមិនប្រាប់ហេតុផលទេ។",
    "✖️ Stopped. I told them it stopped, but not why.",
);
pub const SEE_BUTTON: Text = text("👀 មើលអ្នកណាយល់ព្រមហើយ", "👀 See who accepted");
pub const CANCELLED: Text = text(
    "🗑 លុបហើយ។ Link នោះប្រើលែងបានទេ។",
    "🗑 Deleted. That link no longer works.",
);
pub const NOT_WAITING: Text = text(
    "Link នេះគេយល់ព្រម ឬលុបហើយ ឬហួស ២៤ ម៉ោងហើយ។ ចុច /family ដើម្បីមើល។",
    "This link was already accepted or deleted, or its 24 hours are over. Tap /family to see.",
);
const SEPARATE: Text = text(
    "🔗 Link នីមួយៗសម្រាប់តែអ្នក និងគាត់។ ពួកគាត់មិនឃើញគ្នានៅទីនេះទេ។",
    "🔗 Each link is only between you and that person. They don't see each other here.",
);

pub fn how_it_works(lang: Lang) -> &'static str {
    HOW_IT_WORKS.get(lang)
}

/// What the guard is doing for someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    On,
    NotYet,
    Off,
    /// On as far as the bot knows, but last seen working on this day.
    Quiet(NaiveDate),
}

/// Whom someone helps, as label, name and guard, the names of who helps them, and their unaccepted
/// invites, as label and hours left.
pub fn home(
    people: &[(Label, String, Guard)],
    helpers: &[String],
    waiting: &[(Label, i64)],
    lang: Lang,
) -> String {
    if people.is_empty() && helpers.is_empty() && waiting.is_empty() {
        return HOW_IT_WORKS.get(lang).to_owned();
    }
    let mut parts = vec![
        lang.pick("👨‍👩‍👧 <b>គ្រួសារអ្នក</b>", "👨‍👩‍👧 <b>Your family</b>")
            .to_owned(),
    ];
    if !people.is_empty() {
        let mut lines = vec![
            lang.pick("<b>អ្នកជួយការពារ៖</b>", "<b>You help protect:</b>")
                .to_owned(),
        ];
        lines.extend(people.iter().map(|(label, name, guard)| {
            format!(
                "• {} ({})\n{}",
                capital(label.name(lang)),
                shown_name(name, lang),
                guard_line(*guard, lang)
            )
        }));
        parts.push(lines.join("\n"));
    }
    if !waiting.is_empty() {
        let mut lines = vec![
            lang.pick(
                "⏳ <b>រង់ចាំគាត់យល់ព្រម៖</b>",
                "⏳ <b>Waiting for them to accept:</b>",
            )
            .to_owned(),
        ];
        lines.extend(waiting.iter().zip(1..).map(|((label, hours), number)| {
            format!(
                "{number}. {} ({})",
                label.button(lang),
                time_left(*hours, lang)
            )
        }));
        parts.push(lines.join("\n"));
    }
    if people.len() + waiting.len() > 1 {
        parts.push(SEPARATE.get(lang).to_owned());
    }
    if !helpers.is_empty() {
        let mut lines = vec![
            lang.pick("<b>អ្នកដែលជួយអ្នក៖</b>", "<b>Who helps you:</b>")
                .to_owned(),
        ];
        lines.extend(
            helpers
                .iter()
                .map(|name| format!("• {}", shown_name(name, lang))),
        );
        lines.push(
            lang.pick(
                "បើមានសារហានិភ័យខ្ពស់ ពួកគាត់ដឹងតែប្រភេទបោកប្រាស់ និងម៉ោង មិនឃើញសារទេ។",
                "If you get a High risk message, they learn the kind of scam and the time, never the message.",
            )
            .to_owned(),
        );
        parts.push(lines.join("\n"));
    }
    parts.join("\n\n")
}

fn time_left(hours: i64, lang: Lang) -> String {
    match (hours, lang) {
        (..=1, _) => lang
            .pick("នៅសល់មិនដល់ ១ ម៉ោង", "less than an hour left")
            .to_owned(),
        (_, Lang::Km) => format!("នៅសល់ {hours} ម៉ោង"),
        (_, Lang::En) => format!("{hours} hours left"),
    }
}

fn guard_line(guard: Guard, lang: Lang) -> String {
    match guard {
        Guard::On => lang
            .pick("🟢 បើកការពារហើយ", "🟢 The guard is on")
            .to_owned(),
        Guard::NotYet => lang
            .pick(
                "⚪ មិនទាន់បើកទេ។ សូមជួយគាត់បើក /guard",
                "⚪ Not on yet. Help them turn on /guard",
            )
            .to_owned(),
        Guard::Off => lang
            .pick(
                "🔴 បិទហើយ។ សូមជួយគាត់បើក /guard ម្តងទៀត",
                "🔴 Off. Help them turn /guard on again",
            )
            .to_owned(),
        Guard::Quiet(day) => {
            let day = day.format("%d/%m/%Y");
            match lang {
                Lang::Km => format!("⚪ ខ្ញុំឃើញដំណើរការចុងក្រោយថ្ងៃ {day}"),
                Lang::En => format!("⚪ I last saw it working on {day}"),
            }
        }
    }
}

/// The page with the link, for the helper to send on.
pub fn invite_ready(label: Label, link: &str, lang: Lang) -> String {
    let who = label.name(lang);
    match lang {
        Lang::Km => format!(
            "📨 សូមផ្ញើ link នេះទៅ{}\n📞 តេប្រាប់គាត់សិន ឱ្យគាត់ដឹងថាជាអ្នកមែន\n👇 ចុចប៊ូតុង រួចរើស chat គាត់\n⏳ Link នេះប្រើបានតែម្តង ក្នុង ២៤ ម៉ោង\n\n{link}",
            spaced(who)
        ),
        Lang::En => format!(
            "📨 Now send this link to {who}\n📞 Call them first, so they know it's really you\n👇 Tap the button and choose their chat\n⏳ The link works once, for 24 hours\n\n{link}"
        ),
    }
}

pub fn send_button(label: Label, lang: Lang) -> String {
    match lang {
        Lang::Km => format!("📨 ផ្ញើទៅ{}", spaced(label.name(lang))),
        Lang::En => format!("📨 Send to {}", label.name(lang)),
    }
}

/// Already written in the helper's own name when they share the link.
pub const SHARED: Text = text(
    "ខ្ញុំចង់ជួយការពារអ្នក កុំឱ្យគេបោកតាម Telegram។ សូមបើក link នេះ រួចចុច យល់ព្រម។ បើមិនច្បាស់ថាជាខ្ញុំ សូមតេមកខ្ញុំសិន។",
    "I'd like to help protect you from scams on Telegram. Open this link and tap Accept. If you're not sure it's me, call me first.",
);

pub fn accept_page(helper: &str, lang: Lang) -> String {
    let name = shown_name(helper, lang);
    match lang {
        Lang::Km => format!(
            "👨‍👩‍👧 <b>{name} ចង់ជួយការពារអ្នកពីការបោកប្រាស់</b>\n\nបើមានគេផ្ញើសារហានិភ័យខ្ពស់មក ខ្ញុំនឹងប្រាប់ឱ្យអ្នកប្រយ័ត្ន ហើយប្រាប់ {name} ពីប្រភេទការបោកប្រាស់ និងម៉ោង។\n\n• {name} មិនឃើញសាររបស់អ្នក ឬអ្នកផ្ញើទេ។\n• {name} ក៏ដឹងដែរ ពេលអ្នកបើក ឬបិទ /guard។\n• អ្នកទាំងពីរនឹងឃើញឈ្មោះ និងរូប Telegram របស់គ្នា។\n• អ្នកអាចឈប់ពេលណាក៏បាន។\n\n⚠️ <b>ចុចយល់ព្រមតែពេលអ្នកស្គាល់គាត់ ហើយនិយាយគ្នារឿងនេះរួច។</b> ធនាគារ ប៉ូលិស និង CheckSen មិនផ្ញើ link បែបនេះទេ។"
        ),
        Lang::En => format!(
            "👨‍👩‍👧 <b>{name} wants to help protect you from scams</b>\n\nIf someone sends you a High risk message, I'll warn you, and also tell {name} the kind of scam and the time.\n\n• {name} never sees your messages or who sent them.\n• {name} also learns when your guard goes on or off.\n• You'll see each other's Telegram name and photo.\n• You can stop at any time.\n\n⚠️ <b>Only accept if you know this person and have talked to them about it.</b> Banks, the police and CheckSen never send links like this."
        ),
    }
}

/// To the person who accepted.
pub fn accepted(helper: &str, guard_on: bool, lang: Lang) -> String {
    let name = shown_name(helper, lang);
    let connected = match lang {
        Lang::Km => format!("✅ <b>អ្នកមាន {name} ជួយការពារហើយ</b>"),
        Lang::En => format!("✅ <b>You're connected with {name}</b>"),
    };
    let next = match guard_on {
        true => lang.pick(
            "🛡 អ្នកបើកការពាររួចហើយ មិនបាច់ធ្វើអ្វីទៀតទេ។",
            "🛡 Your guard is already on, so there's nothing more to do.",
        ),
        false => lang.pick(
            "សល់មួយជំហានទៀត៖ បើកមុខងារការពារ។ សូមធ្វើតាមសារខាងក្រោម 👇\nបើបើករួចហើយ មិនបាច់ធ្វើអ្វីទេ។",
            "One more step: turn on the guard. Follow the message below 👇\nAlready on? Then there's nothing to do.",
        ),
    };
    format!("{connected}\n\n{next}")
}

/// To the helper.
pub fn they_accepted(person: &str, label: Label, guard_on: bool, lang: Lang) -> String {
    let name = shown_name(person, lang);
    let who = label.name(lang);
    let next = match guard_on {
        true => lang.pick(
            "🛡 គាត់បើកការពាររួចហើយ។ បើមានសារហានិភ័យខ្ពស់ ខ្ញុំប្រាប់អ្នក។",
            "🛡 Their guard is already on. If they get a High risk message, I'll tell you.",
        ),
        false => lang.pick(
            "⏳ នៅសល់មួយជំហានទៀត៖ គាត់ត្រូវបើកការពារ។ ខ្ញុំផ្ញើរបៀបធ្វើទៅគាត់ហើយ\n📞 តេជួយគាត់៖ /guard បង្ហាញជំហានដដែល\n🔔 ពេលគាត់បើករួច ខ្ញុំនឹងប្រាប់អ្នក",
            "⏳ One more step: they need to turn on the guard. I've sent them how\n📞 Help them on a call: /guard shows the same steps\n🔔 I'll tell you when it's on",
        ),
    };
    match lang {
        Lang::Km => format!(
            "✅ <b>{name} បានយល់ព្រមហើយ</b>\nឥឡូវអ្នកជួយការពារ{}។\n\n{next}\n\nបើខុសមនុស្ស សូមចុច ឈប់។",
            spaced(who)
        ),
        Lang::En => format!(
            "✅ <b>{name} accepted</b>\nYou now help protect {who}.\n\n{next}\n\nNot who you meant? Tap Stop."
        ),
    }
}

/// To a helper, the first time and after they were told it was off.
pub fn guard_is_on(label: Label, lang: Lang) -> String {
    let who = label.name(lang);
    match lang {
        Lang::Km => format!(
            "🛡 {} បើកការពារហើយ។ បើមានសារហានិភ័យខ្ពស់ផ្ញើទៅគាត់ ខ្ញុំនឹងប្រាប់អ្នក។",
            spaced(who)
        ),
        Lang::En => format!(
            "🛡 The guard is now on for {who}. If they get a High risk message, I'll tell you."
        ),
    }
}

/// To a helper, above the same steps the other person has.
pub fn needs_help(label: Label, lang: Lang) -> String {
    let who = label.name(lang);
    match lang {
        Lang::Km => format!(
            "🙋 <b>{} ត្រូវការឱ្យអ្នកជួយបើក CheckSen</b>\n📞 សូមតេទៅគាត់ ហើយធ្វើជាមួយគ្នា\n👇 នេះជាជំហាននៅលើទូរស័ព្ទគាត់",
            spaced(who).trim_start()
        ),
        Lang::En => format!(
            "🙋 <b>{} needs help to turn on the guard</b>\n📞 Call them and do it together\n👇 These are the steps on their phone",
            capital(who)
        ),
    }
}

/// To a helper, once it has been off for a while.
pub fn guard_is_off(label: Label, lang: Lang) -> String {
    let who = label.name(lang);
    match lang {
        Lang::Km => format!(
            "⚠️ <b>/guard របស់{}បិទហើយ</b>\nឥឡូវបើមានសារបោកប្រាស់ទៅគាត់ ខ្ញុំប្រាប់អ្នកមិនបានទេ។\n\n👉 សូមតេសួរគាត់ ហើយជួយបើក /guard ម្តងទៀត។",
            spaced(who)
        ),
        Lang::En => format!(
            "⚠️ <b>The guard is off for {who}</b>\nI can't tell you about scams sent to them now.\n\n👉 Call them, and help them turn on /guard again."
        ),
    }
}

/// To the protected person, once, a day after they accepted.
pub fn not_on_yet(helper: &str, lang: Lang) -> String {
    let name = shown_name(helper, lang);
    match lang {
        Lang::Km => format!(
            "🛡 <b>នៅសល់មួយជំហានទៀត</b>\nអ្នកមិនទាន់បើក CheckSen ទេ ទើប {name} មិនទាន់អាចជួយបានទេ។\n\n👇 សូមធ្វើតាមជំហានខាងក្រោម។"
        ),
        Lang::En => format!(
            "🛡 <b>One step left</b>\nYour guard isn't on yet, so {name} can't help you yet.\n\n👇 Just follow the steps below."
        ),
    }
}

/// To the protected person every month, so nobody is watched without remembering it.
pub fn reminder(helper: &str, lang: Lang) -> String {
    let name = shown_name(helper, lang);
    match lang {
        Lang::Km => format!(
            "👨‍👩‍👧 <b>{name} កំពុងជួយការពារអ្នក</b>\nបើមានសារហានិភ័យខ្ពស់មក គាត់ដឹងតែប្រភេទការបោក និងម៉ោង តែមិនឃើញសារទេ។\n\nបើលែងចង់បាន សូមចុច ឈប់។"
        ),
        Lang::En => format!(
            "👨‍👩‍👧 <b>{name} is helping to protect you</b>\nIf you get a High risk message, they learn the kind of scam and the time, never the message.\n\nDon't want this any more? Tap Stop."
        ),
    }
}

/// To a helper when it ended without them.
pub fn ended_for_helper(label: Label, lang: Lang) -> String {
    let who = label.name(lang);
    match lang {
        Lang::Km => format!(
            "ℹ️ ឈប់ការពារគ្រួសារឱ្យ {} ហើយ។ ខ្ញុំលែងប្រាប់អ្នកពេលមានសារបោកផ្ញើទៅគាត់ហើយ។ បើអ្នកមិនបានដឹងមុន សូមតេសួរគាត់។",
            spaced(who)
        ),
        Lang::En => format!(
            "ℹ️ Family Guard for {who} has stopped. I won't tell you about scams sent to them any more. If you didn't expect this, call them."
        ),
    }
}

/// To the protected person when it ended without them.
pub fn ended_for_protected(helper: &str, lang: Lang) -> String {
    let name = shown_name(helper, lang);
    match lang {
        Lang::Km => format!(
            "ℹ️ ឈប់ការពារគ្រួសារជាមួយ {name} ហើយ។ {name} លែងដឹងពីសារបោកផ្ញើមកអ្នកហើយ។ /guard របស់អ្នកនៅដដែល។"
        ),
        Lang::En => format!(
            "ℹ️ Family Guard with {name} has stopped. {name} won't be told about scams sent to you any more. Your own /guard hasn't changed."
        ),
    }
}

/// On a protected person's own warning, when a helper hears of it.
pub const HELPER_TOLD: Text = text(
    "👨‍👩‍👧 អ្នកក្នុងគ្រួសារដែលជួយអ្នកក៏ដឹងដែរ តែមិនឃើញសារនេះទេ។",
    "👨‍👩‍👧 Your family helper is told too, but never sees the message.",
);
pub const SAY_BUTTON: Text = text("📞 គួរនិយាយអ្វី?", "📞 What to say");
pub const TALKED_BUTTON: Text = text("✅ ខ្ញុំបាននិយាយជាមួយគាត់ហើយ", "✅ I talked to them");
pub const TALKED: Text = text("✅ អ្នកបាននិយាយជាមួយគាត់ហើយ។", "✅ You talked to them.");
pub const PAID_BUTTON: Text = text(
    "🆘 គាត់បានបង់លុយ ឬប្រាប់កូដហើយ",
    "🆘 They already paid or shared a code",
);
pub const CARD_BUTTON: Text = text("📖 របៀបដែលគេបោក", "📖 How this scam works");
pub const WHAT_TO_SAY: Text = text(
    "📞 <b>គួរនិយាយអ្វីជាមួយគាត់</b>\n\n1️⃣ សួរគាត់ថា «បានបង់លុយ ឬប្រាប់កូដទៅអ្នកណាហើយឬនៅ?» បើមានមែន សូមតេទៅធនាគារគាត់ភ្លាម តាមលេខក្នុង app ឬខាងក្រោយកាត។\n2️⃣ បើមិនទាន់ទេ សូមប្រាប់គាត់កុំបង់លុយ កុំប្រាប់កូដ កុំចុច link និងកុំបើក file។\n3️⃣ ស្តាប់គាត់ ហើយកុំបន្ទោសគាត់។ អ្នកណាក៏អាចចាញ់បោកគេបានដែរ។\n4️⃣ សុំឱ្យគាត់ឈប់ឆ្លើយសារនោះ ហើយ block គណនីនោះ។",
    "📞 <b>What to say to them</b>\n\n1️⃣ Ask: \"Have you paid anyone or shared a code?\" If they have, call their bank right away, on the number in its app or on the back of the card.\n2️⃣ If not, tell them not to pay, share a code, tap a link or open a file.\n3️⃣ Listen, and don't blame them. It can happen to anyone.\n4️⃣ Ask them to stop replying and block that account.",
);

pub const TELL_BUTTON: Text = text("👨‍👩‍👧 ប្រាប់គ្រួសារខ្ញុំ", "👨‍👩‍👧 Tell my family");
/// Pop-ups, which Telegram cuts at 200 characters.
pub const TOLD: Text = text(
    "✅ ខ្ញុំប្រាប់គ្រួសារអ្នកហើយ។ ពួកគាត់ដឹងតែប្រភេទបោក និងម៉ោង មិនឃើញសារទេ។",
    "✅ I told your family. They only know the kind of scam and the time, not the message.",
);
pub const ALREADY_TOLD: Text = text(
    "ខ្ញុំបានប្រាប់គ្រួសារអ្នករួចហើយ។",
    "I already told your family about this.",
);
pub const TELL_FAILED: Text = text(
    "ខ្ញុំទាក់ទងគ្រួសារអ្នកមិនបានទេ។ សូមតេទៅពួកគាត់ផ្ទាល់ឥឡូវនេះ។",
    "I couldn't reach your family. Please call them yourself now.",
);
pub const NO_HELPER: Text = text(
    "ពេលនេះមិនមានអ្នកជួយទេ។ ចុច /family ដើម្បីឱ្យគ្រួសារជួយ។",
    "You have no helper right now. Tap /family to connect your family.",
);
pub const HELP_BUTTON: Text = text("🙋 ពឹងគ្រួសារឱ្យជួយ", "🙋 Ask my family to help");
pub const HELP_ASKED: Text = text(
    "✅ ខ្ញុំបានប្រាប់គ្រួសារអ្នក ឱ្យតេមកជួយហើយ។",
    "✅ I asked your family to call and help you.",
);
pub const HELP_ALREADY_ASKED: Text = text(
    "ខ្ញុំទើបតែប្រាប់គ្រួសារអ្នក។ អ្នកក៏អាចតេទៅគាត់បានដែរ។",
    "I just asked your family. You can also call them yourself.",
);
pub const HELP_NOT_NEEDED: Text = text(
    "✅ ខ្ញុំកំពុងជួយមើលហើយ មិនបាច់ធ្វើអ្វីទៀតទេ។",
    "✅ Your guard is already on, so there's nothing more to do.",
);
pub const PRACTICE_SENT: Text = text(
    "🔔 ខ្ញុំបានផ្ញើសារសាកល្បងទៅអ្នកទាំងពីរហើយ។",
    "🔔 I sent a practice message to both of you.",
);
pub const PRACTICE_FAILED: Text = text(
    "ផ្ញើសារសាកល្បងមិនដល់អ្នកទាំងពីរទេ។ សូមឱ្យគាត់បើក @CheckSen_bot ហើយចុច Start រួចសាកម្តងទៀត។",
    "The practice message didn't reach both of you. Ask them to open @CheckSen_bot and tap Start, then try again.",
);
pub const PRACTICE_NEEDS_GUARD: Text = text(
    "អ្នកមិនទាន់បើក /guard ទេ។ សូមបើកសិន រួចសាកម្តងទៀត។",
    "The guard isn't on yet. Turn on /guard first, then try again.",
);
pub const ENOUGH_PRACTICE: Text = text(
    "ថ្ងៃនេះសាកគ្រប់ ៣ ដងហើយ។ សូមសាកម្តងទៀតនៅថ្ងៃស្អែក។",
    "That's 3 practice alerts today. Please try again tomorrow.",
);
const PRACTICE: Text = text(
    "🔔 <b>គ្រាន់តែសាកល្បង គ្មានរឿងអ្វីទេ</b>",
    "🔔 <b>Practice only, nothing is wrong</b>",
);
pub const PRACTICE_WARNING: Text = text(
    "🔔 <b>គ្រាន់តែសាកល្បង គ្មានរឿងអ្វីទេ</b>\n\nបើមានសារហានិភ័យខ្ពស់ផ្ញើមក ខ្ញុំនឹងព្រមានអ្នកនៅទីនេះ។ អ្នកជួយមើលអ្នកក៏ទើបបានសារសាកល្បងដែរ ដូច្នេះដំណើរការហើយ។",
    "🔔 <b>Practice only, nothing is wrong</b>\n\nIf you get a High risk message, I'll warn you right here. Your helper just got a practice alert too, so everything works.",
);

pub fn try_button(name: Option<&str>, lang: Lang) -> String {
    let try_it = lang.pick("🔔 សាកល្បង", "🔔 Try it");
    match name.map(short_name).filter(|name| !name.is_empty()) {
        Some(name) => format!("{try_it}: {}", capital(&name)),
        None => try_it.to_owned(),
    }
}

/// What someone tells their family with one tap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// A High risk message they checked themselves.
    Got(Option<Scam>),
    Scammed,
}

/// To a helper, only because the protected person tapped "Tell my family".
pub fn they_told(label: Label, about: Told, at: DateTime<Utc>, lang: Lang) -> String {
    let who = capital(label.name(lang));
    let time = cambodia_time(at);
    match (about, lang) {
        (Told::Scammed, Lang::Km) => format!(
            "🆘 <b>{who} ប្រាប់ថាត្រូវគេបោក</b>\nម៉ោង៖ {time} (ម៉ោងនៅកម្ពុជា)\n\n👉 សូមតេទៅគាត់ឥឡូវនេះ ហើយជួយគាត់តេទៅធនាគារភ្លាម។"
        ),
        (Told::Scammed, Lang::En) => format!(
            "🆘 <b>{who} says they were scammed</b>\nWhen: {time} (Cambodia time)\n\n👉 Call them now, and help them call their bank right away."
        ),
        (Told::Got(scam), Lang::Km) => format!(
            "🔴 <b>{who} សុំឱ្យខ្ញុំប្រាប់អ្នក</b>\nគាត់ទទួលបានសារមានសញ្ញាបោកប្រាស់។\nប្រភេទ៖ {}\nម៉ោង៖ {time} (ម៉ោងនៅកម្ពុជា)\n\n👉 សូមតេទៅគាត់ឥឡូវនេះ មុនគាត់បង់លុយ ឬប្រាប់លេខកូដ។",
            kind(scam, lang)
        ),
        (Told::Got(scam), Lang::En) => format!(
            "🔴 <b>{who} asked me to tell you</b>\nThey got a message with scam signs.\nKind: {}\nWhen: {time} (Cambodia time)\n\n👉 Call them now, before they pay or share a code.",
            kind(scam, lang)
        ),
    }
}

/// A real alert under a line that says it isn't one.
pub fn practice_alert(label: Label, at: DateTime<Utc>, lang: Lang) -> String {
    let looks = lang.pick("សារពិតនឹងចេញបែបនេះ៖", "A real one looks like this:");
    let alert = alert(label, Some(Scam::Codes), at, false, lang);
    format!("{}\n{looks}\n\n{alert}", PRACTICE.get(lang))
}

fn kind(scam: Option<Scam>, lang: Lang) -> String {
    match scam {
        Some(scam) => escape(scam.button(lang)),
        None => lang
            .pick("សារមានសញ្ញាបោកប្រាស់", "a message with scam signs")
            .to_owned(),
    }
}

fn cambodia_time(at: DateTime<Utc>) -> String {
    let cambodia = FixedOffset::east_opt(7 * 60 * 60).expect("a real offset");
    at.with_timezone(&cambodia).format("%-I:%M %p").to_string()
}

/// To a helper. Has nothing from the message, and not who sent it.
pub fn alert(
    label: Label,
    scam: Option<Scam>,
    at: DateTime<Utc>,
    last_today: bool,
    lang: Lang,
) -> String {
    let who = capital(label.name(lang));
    let kind = kind(scam, lang);
    let time = cambodia_time(at);
    let last = match last_today {
        true => lang.pick(
            "នេះជាសារព្រមានចុងក្រោយសម្រាប់ថ្ងៃនេះ។ អាចមានសារបែបនេះទៀត សូមជួយមើលគាត់ផង។",
            "\n\nThis is my last alert today. There may be more messages like this, so please check on them.",
        ),
        false => "",
    };
    match lang {
        Lang::Km => format!(
            "🔴 <b>{who} អាចកំពុងត្រូវគេបោក</b>\nប្រភេទ៖ {kind}\nម៉ោង៖ {time} (ម៉ោងនៅកម្ពុជា)\n\n👉 សូមតេទៅគាត់ឥឡូវនេះ មុនគាត់បង់លុយ ឬប្រាប់លេខកូដ។{last}"
        ),
        Lang::En => format!(
            "🔴 <b>{who} may be talking to a scammer</b>\nKind: {kind}\nWhen: {time} (Cambodia time)\n\n👉 Call them now, before they pay or share a code.{last}"
        ),
    }
}

/// An alert after its helper tapped "I talked to them".
pub fn talked(alert: &str, lang: Lang) -> String {
    format!("{alert}\n\n{}", TALKED.get(lang))
}

/// A button, where a name needs no escaping but must stay short.
pub fn stop_button(label: Option<Label>, name: &str, lang: Lang) -> String {
    let short = short_name(name);
    let who = match (label, short.is_empty()) {
        (Some(label), true) => capital(label.name(lang)),
        (Some(label), false) => format!("{} ({short})", capital(label.name(lang))),
        (None, true) => lang.pick("អ្នកម្នាក់", "Someone").to_owned(),
        (None, false) => short,
    };
    format!("{}: {who}", STOP_BUTTON.get(lang))
}

/// Numbered like the list on the page, since two invites can have the same label.
pub fn cancel_button(number: usize, label: Label, lang: Lang) -> String {
    let who = label.button(lang);
    match lang {
        Lang::Km => format!("🗑 លុប link {number}៖ {who}"),
        Lang::En => format!("🗑 Delete link {number}: {who}"),
    }
}

fn short_name(name: &str) -> String {
    const LONGEST: usize = 24;
    let name = visible(name);
    let mut short: String = name.trim().chars().take(LONGEST).collect();
    if name.trim().chars().count() > LONGEST {
        short.push('…');
    }
    short
}

fn capital(name: &str) -> String {
    let mut chars = name.chars();
    let first = chars.next().map(|first| first.to_uppercase().to_string());
    first.unwrap_or_default() + chars.as_str()
}

/// Khmer needs no space before its own words, but Latin ones do.
fn spaced(name: &str) -> String {
    match name.starts_with(|c: char| c.is_ascii()) {
        true => format!(" {name} "),
        false => name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_text(lang: Lang) -> Vec<String> {
        let mut texts: Vec<String> = [
            &BUTTON,
            &PROTECT_BUTTON,
            &ACCEPT_BUTTON,
            &DECLINE_BUTTON,
            &STOP_BUTTON,
            &HOW_IT_WORKS,
            &WHO,
            &IN_GROUP,
            &OFF,
            &FAILED,
            &GONE,
            &OWN,
            &ALREADY,
            &TOO_MANY_HELPERS,
            &HELPER_IS_FULL,
            &TOO_MANY_PEOPLE,
            &DECLINED,
            &NOT_ACTIVE,
            &STOPPED,
            &SEE_BUTTON,
            &CANCELLED,
            &NOT_WAITING,
            &SHARED,
            &HELPER_TOLD,
            &SAY_BUTTON,
            &TALKED_BUTTON,
            &TALKED,
            &PAID_BUTTON,
            &CARD_BUTTON,
            &WHAT_TO_SAY,
            &TELL_BUTTON,
            &TOLD,
            &ALREADY_TOLD,
            &TELL_FAILED,
            &NO_HELPER,
            &HELP_BUTTON,
            &HELP_ASKED,
            &HELP_ALREADY_ASKED,
            &HELP_NOT_NEEDED,
            &PRACTICE_SENT,
            &PRACTICE_FAILED,
            &PRACTICE_NEEDS_GUARD,
            &ENOUGH_PRACTICE,
            &PRACTICE_WARNING,
        ]
        .map(|text| text.get(lang).to_owned())
        .to_vec();
        let guards = [
            Guard::On,
            Guard::NotYet,
            Guard::Off,
            Guard::Quiet(NaiveDate::default()),
        ];
        let people = guards.map(|guard| (Label::Mum, "Sok".to_owned(), guard));
        texts.push(home(&people, &["Dara".to_owned()], &[], lang));
        texts.push(home(&[], &[], &[(Label::Mum, 24), (Label::Other, 1)], lang));
        for guard_on in [true, false] {
            texts.push(accepted("Dara", guard_on, lang));
        }
        texts.push(accept_page("Dara", lang));
        texts.extend([
            ended_for_protected("Dara", lang),
            not_on_yet("Dara", lang),
            reminder("Dara", lang),
        ]);
        for label in Label::ALL {
            assert_eq!(Label::parse(label.as_str()), Some(label));
            texts.extend([
                label.button(lang).to_owned(),
                label.name(lang).to_owned(),
                invite_ready(label, "https://t.me/x", lang),
                send_button(label, lang),
                they_accepted("Sok", label, true, lang),
                they_accepted("Sok", label, false, lang),
                guard_is_on(label, lang),
                needs_help(label, lang),
                ended_for_helper(label, lang),
                guard_is_off(label, lang),
                alert(label, None, DateTime::default(), true, lang),
                practice_alert(label, DateTime::default(), lang),
                they_told(label, Told::Got(None), DateTime::default(), lang),
                they_told(label, Told::Scammed, DateTime::default(), lang),
                try_button(Some(label.name(lang)), lang),
                alert(label, Some(Scam::Codes), DateTime::default(), false, lang),
                stop_button(Some(label), "Sok", lang),
                cancel_button(1, label, lang),
            ]);
        }
        texts
    }

    #[test]
    fn no_family_text_says_safe_and_each_is_in_its_language() {
        for lang in [Lang::Km, Lang::En] {
            for text in every_text(lang) {
                assert!(!text.contains("សុវត្ថិភាព"), "{text}");
                assert!(!text.to_lowercase().contains("safe"), "{text}");
                assert_eq!(Lang::of(&text), Some(lang), "{text}");
                assert!(!text.contains("  "), "{text}");
            }
        }
    }

    #[test]
    fn a_pop_up_fits_what_telegram_shows() {
        for lang in [Lang::Km, Lang::En] {
            for text in [
                &FAILED,
                &GONE,
                &OWN,
                &ALREADY,
                &TOO_MANY_HELPERS,
                &HELPER_IS_FULL,
                &TOO_MANY_PEOPLE,
                &NOT_ACTIVE,
                &HELP_ASKED,
                &HELP_ALREADY_ASKED,
                &HELP_NOT_NEEDED,
                &CANCELLED,
                &NOT_WAITING,
            ] {
                assert!(text.get(lang).chars().count() <= 200);
            }
        }
    }

    #[test]
    fn a_helpers_name_cannot_be_a_link_or_markup() {
        for lang in [Lang::Km, Lang::En] {
            let name = "<b>t.me/x</b>\u{202E} @evil_help /forget 012 345 678";
            for text in [
                accept_page(name, lang),
                accepted(name, false, lang),
                they_accepted(name, Label::Mum, false, lang),
                ended_for_protected(name, lang),
                not_on_yet(name, lang),
                reminder(name, lang),
                home(
                    &[(Label::Mum, name.to_owned(), Guard::On)],
                    &[name.to_owned()],
                    &[],
                    lang,
                ),
            ] {
                assert!(text.contains("&lt;b&gt;t[.]me/x&lt;/b&gt;"), "{text}");
                for live in ["\u{202E}", "@evil", " /forget", "012", "<b>t"] {
                    assert!(!text.contains(live), "{live} in {text}");
                }
            }
        }
    }

    #[test]
    fn the_accept_page_always_warns() {
        for name in ["", "Dara", "ABA Bank", "CheckSen Support", "\u{3164}"] {
            assert!(accept_page(name, Lang::En).contains("Only accept if you know this person"));
            assert!(accept_page(name, Lang::Km).contains("យល់ព្រមតែពេលអ្នកស្គាល់គាត់"));
        }
        assert!(accept_page("", Lang::En).contains("someone wants to help"));
    }

    #[test]
    fn an_alert_says_who_what_and_when_in_cambodia() {
        let at = DateTime::from_timestamp(1_767_079_440, 0).unwrap();
        assert_eq!(
            alert(Label::Mum, Some(Scam::Codes), at, false, Lang::En),
            "🔴 <b>Mum may be talking to a scammer</b>\nKind: 🔑 Codes and OTPs\nWhen: 2:24 PM (Cambodia time)\n\n👉 Call them now, before they pay or share a code."
        );
        assert!(alert(Label::Child, None, at, true, Lang::En).starts_with("🔴 <b>Your child may"));
    }

    #[test]
    fn home_lists_who_has_not_accepted_yet() {
        let waiting = [(Label::Friend, 23), (Label::Friend, 1)];
        assert_eq!(
            home(&[], &[], &waiting, Lang::En),
            "👨‍👩‍👧 <b>Your family</b>\n\n\
             ⏳ <b>Waiting for them to accept:</b>\n\
             1. 🙂 A friend (23 hours left)\n\
             2. 🙂 A friend (less than an hour left)\n\n\
             🔗 Each link is only between you and that person. They don't see each other here."
        );
        assert_eq!(
            cancel_button(2, Label::Friend, Lang::En),
            "🗑 Delete link 2: 🙂 A friend"
        );
    }

    #[test]
    fn home_says_links_are_separate_only_when_there_are_two() {
        let mum = [(Label::Mum, "Sok".to_owned(), Guard::On)];
        let helper = ["Dara".to_owned()];
        let separate = |text: String| text.contains("only between you and that person");
        assert!(!separate(home(&mum, &helper, &[], Lang::En)));
        assert!(!separate(home(&[], &[], &[(Label::Dad, 5)], Lang::En)));
        assert!(separate(home(&mum, &[], &[(Label::Dad, 5)], Lang::En)));
    }

    #[test]
    fn a_stop_button_stays_short() {
        let long = stop_button(Some(Label::Mum), &"x".repeat(200), Lang::En);
        assert!(long.chars().count() < 45 && long.contains('…'), "{long}");
        assert_eq!(stop_button(None, " ", Lang::En), "✖️ Stop: Someone");
    }
}
