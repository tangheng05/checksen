//! The "Scam or not?" quiz's questions and pages.

use super::{Lang, Text, text};

pub struct Question {
    pub scam: bool,
    pub message: Text,
    pub reason: Text,
}

const fn scam(message: Text, reason: Text) -> Question {
    Question {
        scam: true,
        message,
        reason,
    }
}

const fn ordinary(message: Text, reason: Text) -> Question {
    Question {
        scam: false,
        message,
        reason,
    }
}

pub const QUESTIONS: [Question; 12] = [
    scam(
        text(
            "សួស្តី ខ្ញុំជាបុគ្គលិកធនាគារ។ គណនីរបស់អ្នកមានបញ្ហា សូមផ្ញើលេខកូដ ៦ ខ្ទង់ ដែលទើបចូលទូរស័ព្ទអ្នក មកឱ្យខ្ញុំ។",
            "Hello, this is bank staff. There's a problem with your account. Please send me the 6-digit code that just arrived on your phone.",
        ),
        text(
            "ធនាគារមិនដែលសុំលេខកូដទេ។ អ្នកណាបានលេខកូដ អាចចូលគណនីរបស់អ្នកបាន។",
            "Banks never ask for your code. Whoever has the code can get into your account.",
        ),
    ),
    ordinary(
        text(
            "អ្នកកំពុងចូលគណនីខ្លួនឯង ហើយទទួលបានសារ៖ លេខកូដរបស់អ្នកគឺ 482913។ កុំប្រាប់លេខនេះទៅអ្នកណា។",
            "You're signing in to your own account and get this: Your code is 482913. Don't share it with anyone.",
        ),
        text(
            "លេខកូដនេះជារឿងធម្មតាទេ ព្រោះអ្នកកំពុងចូលគណនីខ្លួនឯង។ បើអ្នកមិនបានសុំលេខកូដទេ អាចមានគេកំពុងព្យាយាមចូលគណនីអ្នក។",
            "The code is ordinary because you're signing in yourself. If you didn't ask for one, someone may be trying to get into your account.",
        ),
    ),
    scam(
        text(
            "បង ខ្ញុំត្រូវការលុយបន្ទាន់ ខ្ចី $200 សិនបានទេ? ស្អែកសងវិញ។ ផ្ញើតាម QR នេះណា កុំទាន់តេមក ខ្ញុំកំពុងប្រជុំ។",
            "Hey, I need money urgently. Can you lend me $200? I'll pay you back tomorrow. Use this QR code, and don't call yet, I'm in a meeting.",
        ),
        text(
            "គណនីមិត្តភក្តិអាចត្រូវគេលួច។ គេមិនឱ្យតេ ព្រោះខ្លាចអ្នកដឹង។ តេសួរមិត្តសិន ហើយមើលឈ្មោះលើ QR។",
            "A friend's account can be stolen. The scammer doesn't want you to call, because you'd find out. Call your friend first, and check the name on the QR.",
        ),
    ),
    ordinary(
        text(
            "ឥវ៉ាន់បងនឹងដល់រសៀលនេះ។ អ្នកដឹកនឹងតេមកបងមុនពេលទៅដល់ ហើយបងបង់លុយពេលទទួលឥវ៉ាន់។",
            "Your parcel will arrive this afternoon. The driver will call you before arriving, and you pay when you receive it.",
        ),
        text(
            "សារនេះមិនសុំលុយមុន មិនសុំលេខកូដ ហើយគ្មាន link ឱ្យចុចទេ។ ប៉ុន្តែបង់លុយ តែបើជារបស់ដែលអ្នកបានកុម្ម៉ង់ប៉ុណ្ណោះ។",
            "It doesn't ask for money up front or for a code, and there's no link to tap. But pay only if it's something you ordered.",
        ),
    ),
    scam(
        text(
            "អបអរសាទរ! អ្នកឈ្នះ iPhone មួយគ្រឿង។ បង់ថ្លៃដឹក $15 ថ្ងៃនេះ ដើម្បីទទួលរង្វាន់។",
            "Congratulations! You've won an iPhone. Pay the $15 delivery fee today to get your prize.",
        ),
        text(
            "រង្វាន់ពិតមិនសុំលុយមុនទេ។ បង់ហើយ គេនឹងបាត់ខ្លួន ឬសុំថែមទៀត។",
            "A real prize never asks you to pay first. Once you pay, the scammer disappears or asks for more.",
        ),
    ),
    scam(
        text(
            "ធ្វើការនៅផ្ទះ ចុច like វីដេអូ បាន $50 ក្នុងមួយថ្ងៃ។ ដាក់លុយកក់ $20 ដើម្បីចាប់ផ្តើម។",
            "Work from home: tap Like on videos and earn $50 a day. Pay a $20 deposit to start.",
        ),
        text(
            "ការងារពិតបង់លុយឱ្យអ្នក មិនមែនអ្នកបង់លុយឱ្យគេទេ។",
            "A real job pays you. You don't pay them.",
        ),
    ),
    scam(
        text(
            "សំបុត្រការខ្ញុំណាបង បើកមើលផង 👉 wedding-card.apk",
            "Here's my wedding invitation, take a look 👉 wedding-card.apk",
        ),
        text(
            "File .apk ជា app មិនមែនសំបុត្រការទេ។ វាអាចលួចលេខកូដពីទូរស័ព្ទរបស់អ្នក។",
            "An .apk file is an app, not an invitation. It can steal codes from your phone.",
        ),
    ),
    ordinary(
        text(
            "សូមជម្រាបមាតាបិតា សាលានឹងឈប់សម្រាកថ្ងៃច័ន្ទ ហើយចូលរៀនវិញថ្ងៃអង្គារ។",
            "Dear parents, the school will be closed on Monday, and classes start again on Tuesday.",
        ),
        text(
            "សារនេះគ្រាន់តែប្រាប់ព័ត៌មាន។ វាមិនសុំលុយ លេខកូដ ឬឱ្យចុចអ្វីទេ។",
            "It only gives information. It doesn't ask for money or a code, or for you to tap anything.",
        ),
    ),
    scam(
        text(
            "ខ្ញុំផ្ទេរលុយច្រឡំចូលគណនីបង $300។ សូមបងផ្ទេរមកគណនីថ្មីនេះវិញផង បន្ទាន់ណា។",
            "I sent $300 to your account by mistake. Please send it back to this new account. It's urgent.",
        ),
        text(
            "លុយនោះអាចជាលុយដែលគេបោកពីអ្នកដទៃ។ កុំផ្ទេរទៅវិញដោយខ្លួនឯង ឱ្យធនាគារដោះស្រាយ។",
            "That money may have been scammed from someone else. Don't send it back yourself; let the bank sort it out.",
        ),
    ),
    scam(
        text(
            "ជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផងបង! ចុច link នេះ រួចបញ្ចូលលេខទូរស័ព្ទ និងលេខកូដ Telegram។",
            "Please vote for my niece! Tap this link, then enter your phone number and Telegram code.",
        ),
        text(
            "Link បោះឆ្នោតបែបនេះលួចគណនី Telegram។ កុំបញ្ចូលលេខកូដលើគេហទំព័រណាទាំងអស់។",
            "Voting links like this steal Telegram accounts. Never type your code into any website.",
        ),
    ),
    ordinary(
        text(
            "សាខាធនាគារនឹងបិទនៅថ្ងៃបុណ្យជាតិ។ អ្នកនៅតែអាចប្រើ app ធនាគារលើទូរស័ព្ទបានធម្មតា។",
            "Bank branches will be closed on the national holiday. You can still use the bank app on your phone as usual.",
        ),
        text(
            "សារនេះមិនសុំឱ្យអ្នកចុច link ផ្ញើលេខកូដ ឬផ្ទេរលុយទេ។",
            "It doesn't ask you to tap a link, send a code or move money.",
        ),
    ),
    scam(
        text(
            "នេះខាងនគរបាល។ គណនីរបស់អ្នកពាក់ព័ន្ធនឹងការលាងលុយ។ ផ្ទេរលុយមកគណនីត្រួតពិនិត្យនេះ បើមិនចង់ត្រូវចាប់ខ្លួន។",
            "This is the police. Your account is linked to money laundering. Transfer your money to this account for inspection, or you'll be arrested.",
        ),
        text(
            "នគរបាលមិនដែលប្រាប់ឱ្យផ្ទេរលុយតាមទូរស័ព្ទ ឬ Telegram ទេ។ ឈប់និយាយ ហើយតេទៅលេខ 117។",
            "Police never ask you over the phone or Telegram to transfer money. Stop talking to them and call 117.",
        ),
    ),
];

pub const SCAM_BUTTON: Text = text("🚩 បោក", "🚩 Scam");
pub const ORDINARY_BUTTON: Text = text("👌 ធម្មតា", "👌 Ordinary");
pub const NEXT_BUTTON: Text = text("បន្ទាប់ ▶️", "Next ▶️");
pub const AGAIN_BUTTON: Text = text("🔁 លេងម្តងទៀត", "🔁 Play again");
pub const CHALLENGE_BUTTON: Text = text("📣 អញ្ជើញមិត្តលេង", "📣 Challenge a friend");

const HEADING: Text = text("❓ បោក ឬអត់?", "❓ Scam or not?");
const ASK: Text = text(
    "បើអ្នកទទួលបានសារនេះ តើជាសារបោក ឬសារធម្មតា?",
    "If you got this message, is it a scam or an ordinary one?",
);
const RIGHT: Text = text("✅ ត្រូវហើយ!", "✅ That's right!");
const WRONG: Text = text("❌ មិនត្រូវទេ។", "❌ Not quite.");
const WAS_SCAM: Text = text("នេះជាសារបោក។", "This one is a scam.");
const WAS_ORDINARY: Text = text("នេះជាសារធម្មតា។", "This one is ordinary.");
const PERFECT: Text = text(
    "ពូកែណាស់! ប្រាប់គ្រួសារឱ្យសាកលេងដែរ។",
    "Excellent! Get your family to try it too.",
);
const GOOD: Text = text(
    "ល្អហើយ! មើលល្បិចផ្សេងទៀតនៅ /scams",
    "Good! See more tricks at /scams",
);
const HARD: Text = text(
    "កុំបារម្ភ ល្បិចទាំងនេះពិបាកមើលណាស់។ អានបន្ថែមនៅ /scams",
    "Don't worry, these are hard to spot. Read more at /scams",
);
const SEND_IT: Text = text(
    "សង្ស័យសារណា ផ្ញើមកខ្ញុំឆែកសិន។",
    "Not sure about a message? Send it to me first.",
);

/// `n` counts from 1.
pub fn question_page(n: usize, question: &Question, lang: Lang) -> String {
    format!(
        "{} ({n}/5)\n\n«{}»\n\n{}",
        HEADING.get(lang),
        question.message.get(lang),
        ASK.get(lang)
    )
}

pub fn answer_page(question: &Question, right: bool, lang: Lang) -> String {
    let verdict = if right { RIGHT } else { WRONG };
    let kind = if question.scam {
        WAS_SCAM
    } else {
        WAS_ORDINARY
    };
    format!(
        "{} {}\n\n«{}»\n\n{}",
        verdict.get(lang),
        kind.get(lang),
        question.message.get(lang),
        question.reason.get(lang)
    )
}

pub fn score_page(score: usize, lang: Lang) -> String {
    let heading = match lang {
        Lang::Km => format!("🏁 អ្នកបាន {score}/5"),
        Lang::En => format!("🏁 You got {score}/5"),
    };
    let praise = match score {
        5.. => PERFECT,
        3..=4 => GOOD,
        _ => HARD,
    };
    format!("{heading}\n\n{}\n\n{}", praise.get(lang), SEND_IT.get(lang))
}

pub const LINK: &str = "https://t.me/CheckSen_bot?start=quiz";

/// What "Challenge a friend" writes next to the link.
pub fn challenge(score: usize, lang: Lang) -> String {
    match lang {
        Lang::Km => format!("ខ្ញុំបាន {score}/5 ក្នុងល្បែង «បោក ឬអត់?»។ អ្នកវិញ?"),
        Lang::En => format!("I got {score}/5 in \"Scam or not?\". Can you beat me?"),
    }
}

/// The same from a button sent before it opened a link.
pub fn shared_score(score: usize, lang: Lang) -> String {
    let try_it = lang.pick(" សាកមើល៖", "");
    format!(
        "{}{try_it} t.me/CheckSen_bot?start=quiz",
        challenge(score, lang)
    )
}

/// Every message the quiz shows or shares.
pub(super) fn pages(lang: Lang) -> impl Iterator<Item = String> {
    let questions = QUESTIONS.iter().flat_map(move |question| {
        let asked = (1..=5).map(move |n| question_page(n, question, lang));
        let answered = [true, false].map(|right| answer_page(question, right, lang));
        asked.chain(answered)
    });
    let scores = (0..=5).flat_map(move |score| {
        // Telegram puts the link above the words.
        let sent = format!("{LINK}\n{}", challenge(score, lang));
        [score_page(score, lang), shared_score(score, lang), sent]
    });
    questions.chain(scores)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LANGS: [Lang; 2] = [Lang::Km, Lang::En];

    fn every_page(lang: Lang) -> Vec<String> {
        let mut pages = Vec::new();
        for (n, question) in QUESTIONS.iter().enumerate() {
            pages.push(question_page(n % 5 + 1, question, lang));
            pages.push(answer_page(question, true, lang));
            pages.push(answer_page(question, false, lang));
        }
        for score in 0..=5 {
            pages.push(score_page(score, lang));
            pages.push(shared_score(score, lang));
        }
        pages
    }

    #[test]
    fn every_question_has_both_languages_and_no_page_mixes_them_or_says_safe() {
        assert_eq!(QUESTIONS.len(), 12);
        assert_eq!(QUESTIONS.iter().filter(|q| q.scam).count(), 8);
        for question in &QUESTIONS {
            for part in [&question.message, &question.reason] {
                assert_eq!(Lang::of(part.km), Some(Lang::Km), "{}", part.km);
                assert_eq!(Lang::of(part.en), Some(Lang::En), "{}", part.en);
            }
        }
        for lang in LANGS {
            let buttons = [
                SCAM_BUTTON,
                ORDINARY_BUTTON,
                NEXT_BUTTON,
                AGAIN_BUTTON,
                CHALLENGE_BUTTON,
            ];
            let buttons = buttons.map(|button| button.get(lang).to_owned());
            for text in every_page(lang).iter().chain(&buttons) {
                assert_eq!(Lang::of(text), Some(lang), "{text}");
                assert!(
                    !text.contains("សុវត្ថិភាព") && !text.to_lowercase().contains("safe"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn pages_keep_the_example_and_say_what_it_was() {
        for lang in LANGS {
            for question in &QUESTIONS {
                let example = format!("\n«{}»\n", question.message.get(lang));
                assert!(question_page(1, question, lang).contains(&example));
                for right in [true, false] {
                    let page = answer_page(question, right, lang);
                    assert!(page.contains(&example), "{page}");
                    assert!(page.ends_with(question.reason.get(lang)), "{page}");
                }
            }
        }
    }

    #[test]
    fn the_score_page_praises_or_points_to_the_guide() {
        for (score, line) in [(0, "hard to spot"), (2, "hard to spot"), (3, "Good!")] {
            assert!(score_page(score, Lang::En).contains(line), "{score}");
        }
        assert!(score_page(4, Lang::En).contains("Good!"));
        assert!(score_page(5, Lang::En).contains("Excellent!"));
        assert_eq!(
            shared_score(3, Lang::Km),
            "ខ្ញុំបាន 3/5 ក្នុងល្បែង «បោក ឬអត់?»។ អ្នកវិញ? សាកមើល៖ t.me/CheckSen_bot?start=quiz"
        );
        assert_eq!(
            shared_score(3, Lang::En),
            "I got 3/5 in \"Scam or not?\". Can you beat me? t.me/CheckSen_bot?start=quiz"
        );
    }
}
