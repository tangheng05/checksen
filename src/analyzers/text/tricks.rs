//! Tricks reported in 2025 and 2026, each asking for one unusual thing.

use super::*;

const PERSONAL: &str = concat!(
    r"\b(?:id (?:card|number)|national id|phone number|your (?:phone|name|details|bank)|bank account|otp|code)\b",
    r"|អត្តសញ្ញាណ|លេខ\s?ទូរស័ព្ទ|លេខ\s?គណនី|លេខ\s?កូដ|ព័ត៌មាន\s?ផ្ទាល់ខ្លួន",
);
const PAY: &str =
    r"\b(?:pay|send|transfer|deposit)\b|\b(?:usdt|bitcoin|btc)\b|បង់|ផ្ទេរ|វេរ|ផ្ញើ\s?(?:លុយ|ប្រាក់)";

/// A quarter or half of a year, which ends like "gold".
static NOT_GOLD: LazyLock<Regex> = LazyLock::new(|| compile("ត្រីមាស|ឆមាស"));

/// Khmer letters touch the English words beside them.
fn beside_khmer(pattern: &str) -> String {
    let plain = pattern.replace(r"(?-u:\b)", r"\b");
    plain.replace(r"\b", r"(?-u:\b)")
}

pub(super) fn rules() -> Vec<Rule> {
    let quiet = format!("{NEWS_OR_WARNING}|{NEVER_SHARE}");
    let told = |rule: Rule| rule.unless_about(TELLS);
    let new = |signal, all: &[&str]| {
        let all: Vec<_> = all.iter().map(|pattern| beside_khmer(pattern)).collect();
        let all: Vec<_> = all.iter().map(String::as_str).collect();
        told(Rule::new(signal, &all, Some(&quiet)))
    };
    vec![
        new(
            Signal::FakeAid,
            &[
                r"\bgovernment\b|\bministry\b|\bstate aid\b|រដ្ឋាភិបាល|ក្រសួង|ពី\s?រដ្ឋ|របស់\s?រដ្ឋ",
                r"\b(?:cash )?(?:assistance|subsid(?:y|ies)|grants?|relief|handouts?|aid)\b|ឧបត្ថម្ភ|ជំនួយ",
                r"\b(?:eligib\w+|claim|fill (?:in|out)|register|apply|click)\b|ពិនិត្យ\s?សិទ្ធិ|មានសិទ្ធិ|បំពេញ|ចុះឈ្មោះ|ចុច",
                &format!("{PERSONAL}|{LINK}"),
            ],
        )
        .unless_about(&format!(
            r"{TELLS}|\bcommune\b|\bsangkat\b|\bidpoor\b|សាលា\s?(?:ឃុំ|សង្កាត់|ក្រុង|ស្រុក)|សមធម៌|\.gov\.kh|\bfirst aid\b"
        ))
        .ignoring(&NOT_THE_OFFER),
        new(
            Signal::PaidProtection,
            &[
                r"\b(?:facebook|telegram|tiktok|instagram|page)\b|ហ្វេសប៊ុក|តេឡេក្រាម|ទីកតុក|ផេក|page",
                concat!(
                    r"\bprotect (?:your|you|the)\b[^.!?\n]{0,60}\b(?:hack\w*|report\w*|ban(?:s|ned|ning)?|disabl\w*)\b",
                    r"|\b(?:recover|restore|get back|unlock)\b[^.!?\n]{0,40}\b(?:hacked|disabled|banned|lost|stolen)\b[^.!?\n]{0,20}\b(?:account|page|facebook|telegram)\b",
                    r"|(?:សេវា|ទទួល)\s?(?:ជួយ\s?)?ការពារ[^។!?\n]{0,60}(?:hack|ហេក|report|រាយការណ៍|បិទ)",
                    r"|(?:សង្គ្រោះ|យក|ដោះ)[^។!?\n]{0,40}(?:គណនី|page|ផេក|facebook|telegram|tiktok)[^។!?\n]{0,40}(?:hack|ហេក|បាត់|ជាប់|disable)[^។!?\n]{0,30}(?:មកវិញ|វិញ)",
                    r"|(?:hack|ហេក|disable)\w*[^។\n]{0,20}(?:យើង|សេវា)[^។\n]{0,20}(?:យក|សង្គ្រោះ|ដោះ)[^។\n]{0,20}វិញ",
                ),
                &format!(
                    r"{SUM}|\bpay\b|\bfee\b|\bprice\b|បង់\s?(?:លុយ|ប្រាក់|មុន)|តម្លៃ|ថ្លៃសេវា"
                ),
            ],
        ),
        new(
            Signal::HandOverCash,
            &[
                concat!(
                    r"\b(?:hand|give|deliver|pass|surrender)\b[^.!?\n]{0,30}\b(?:cash|gold|jewel\w*|it|them)\b[^.!?\n]{0,30}\b(?:to|with) (?:our|the|an?|my) (?:\w+ )?(?:officers?|agents?|police|inspectors?|investigators?)\b",
                    r"|\b(?:officers?|agents?|police|inspectors?|investigators?)\b[^.!?\n]{0,60}\b(?:collect|pick up|take|receive) (?:the |your |all )*(?:cash|gold|jewel\w*)\b",
                    r"|\b(?:officers?|agents?|police|inspectors?|investigators?)\b[^\n]{0,80}\b(?:hand|give|pass) (?:him|her|them) (?:all )?(?:the |your )?(?:cash|gold|jewel\w*)\b",
                    r"|(?:ប្រគល់|ជូន|ឱ្យ)[^។!?\n]{0,30}(?:មន្ត្រី|ប៉ូលិស|នគរបាល|ភ្នាក់ងារ|តំណាង)(?:របស់)?(?:យើង)?",
                ),
                r"\b(?:cash|gold|jewel\w*)\b|លុយ\s?សុទ្ធ|សាច់\s?ប្រាក់|មាស",
                concat!(
                    r"\b(?:investigat\w+|inspect\w*|money laundering|(?:the|your|this) case|evidence|to verify|verification)\b|\b(?:to|at) your (?:house|home|door)\b",
                    r"|ផ្ទៀងផ្ទាត់|ស៊ើបអង្កេត|ពិនិត្យ|លាងលុយ|សំណុំរឿង|ភស្តុតាង|(?:ដល់|ទៅ|មក)\s?ផ្ទះ",
                ),
            ],
        )
        .unless_about(&format!(r"{TELLS}|\breceipt\b|បង្កាន់ដៃ"))
        .ignoring(&NOT_GOLD),
        // Sends every call to another number; turning that off starts with "##" and names no number.
        told(Rule::new(
            Signal::ForwardsCalls,
            &[r"(?:^|[^*#\d])\*{1,2}(?:21|61|62|67|002|004|401)\*\s?\+?\d[\d -]{6,}"],
            None,
        )),
        new(
            Signal::BotAccess,
            &[
                r"\bchat automation\b|\bsecretary mode\b|\bbusiness (?:chat ?)?bots?\b|\bsettings\b[^.!?\n]{0,60}\bchat ?bots?\b|\bchat ?bots? (?:in|under) settings\b",
                r"\b(?:connect|add|allow|enable|link)\b|ភ្ជាប់|អនុញ្ញាត|បន្ថែម|បើក",
                r"\b(?:gifts?|free (?:telegram )?premium|premium (?:for )?free|rewards?|prizes?|bonus|earn)\b|premium\s?ឥតគិតថ្លៃ|រង្វាន់|កាដូ|អំណោយ",
            ],
        ),
        new(
            Signal::SupplierOrder,
            &[
                r"\b(?:want|like|need|wish) to (?:order|book)\b|\bplace an order\b|\b(?:new|big|large|bulk) order\b|\border (?:for|of) \d|(?:ចង់|សុំ|សូម)\s?(?:កម្មង់|កុម្ម៉ង់)",
                concat!(
                    r"\b(?:from|to) (?:our|my|this|the|another) (?:\w+ )?(?:supplier|vendor|shop|distributor)\b",
                    r"|អ្នក\s?ផ្គត់ផ្គង់|ហាង\s?(?:របស់\s?)?(?:យើង|គេ)|ក្រុមហ៊ុន\s?ផ្គត់ផ្គង់",
                ),
                r"\b(?:pay|buy|transfer|purchase)\b[^.!?\n]{0,80}\bfirst\b|(?:បង់|ទិញ|ផ្ទេរ|វេរ)[^។!?\n]{0,60}សិន",
                r"\b(?:pay|refund|reimburse|return)\b[^.!?\n]{0,30}\b(?:you|back|together|later)\b|សង[^។!?\n]{0,10}វិញ|សងបង|ទូទាត់\s?ជូន",
            ],
        ),
        new(
            Signal::LinksDevice,
            &[
                r"\bwhatsapp\b|វ៉ាត់សាប់",
                r"\blink(?:ed)? (?:a )?devices?\b|\blink with (?:a )?phone number\b|ភ្ជាប់\s?ឧបករណ៍",
                concat!(
                    r"\b(?:enter|type|put|use)\b[^.!?\n]{0,20}\b(?:this|the following|my|our) (?:\d[- ]digit )?code\b|\bcode[\s:]+[a-z0-9]{4}-[a-z0-9]{4}\b",
                    r"|(?:វាយ|បញ្ចូល|ដាក់)[^។!?\n]{0,10}កូដ\s?(?:នេះ|ខាងក្រោម)",
                ),
            ],
        ),
        new(
            Signal::ScanToReceive,
            &[concat!(
                r"\bscan\b[^.!?\n]{0,30}\b(?:qr|khqr)\b[^.!?\n]{0,25}\b(?:to|and|you(?:['’]ll| will)?) (?:receive|get|collect|claim|accept)\b[^.!?\n]{0,25}\b(?:money|cash|payment|refund|transfer|salary)\b",
                r"|\b(?:to|can) (?:receive|get|collect|claim) (?:the |your |my )?(?:money|cash|payment|refund|transfer|salary)\b[^.!?\n]{0,20}\bscan\b[^.!?\n]{0,20}\b(?:qr|khqr)\b",
                r"|ស្កេន[^។!?\n]{0,30}(?:ដើម្បី|នឹង|អាច)\s?(?:ទទួល|បើក|យក)(?:បាន)?\s?(?:លុយ|ប្រាក់)",
                r"|(?:ដើម្បី|ចង់)\s?(?:ទទួល|បើក)\s?(?:លុយ|ប្រាក់)[^។\n]{0,30}ស្កេន",
            )],
        )
        // A shop's own QR is there for customers to scan.
        .unless_about(&format!(
            r"{TELLS}|\b(?:customers?|buyers?|clients?|people|them) (?:can |to |will )?(?:scan|pay)|\bcash ?back\b|(?:អតិថិជន|ភ្ញៀវ|អ្នកទិញ|គេ|គាត់)\s?(?:អាច\s?)?ស្កេន|(?:លុយ|ប្រាក់)\s?(?:អាប់|ត្រឡប់)"
        )),
        new(
            Signal::RomanceBait,
            &[
                concat!(
                    r"\bi(?: am|'m) (?:currently )?(?:an? )?(?:\w+ ){0,3}(?:doctor|surgeon|soldier|general|captain|engineer|pilot|sailor|nurse|officer|widow(?:er)?)\b",
                    r"|ខ្ញុំ\s?ជា\s?(?:គ្រូពេទ្យ|វេជ្ជបណ្ឌិត|ទាហាន|វិស្វករ|កាពីតែន|ឧត្តមសេនីយ៍)",
                ),
                concat!(
                    r"\b(?:syria|yemen|iraq|afghanistan|ukraine|gaza|libya|oil rig|offshore|peace ?keep\w*|un mission|us army|military base|on (?:a|the|my) ship|at sea|abroad|overseas)\b",
                    r"|ស៊ីរី|យេម៉ែន|អ៊ីរ៉ាក់|អាហ្វហ្គានីស្ថាន|អ៊ុយក្រែន|សមរភូមិ|បរទេស|អង្គការ\s?សហប្រជាជាតិ|កប៉ាល់",
                ),
                &format!(
                    r"(?:\b(?:(?:please|pls|just|kindly|(?:can|could|would) you)\b[^.!?\n]{{0,20}}\b(?:send|lend|pay|transfer|help)|(?:send|lend|transfer|help) me|i need)\b[^.!?\n]{{0,40}}(?:{SUM}|\b(?:money|cash|fee)\b))|(?:(?:សូម|ជួយ)[^។!?\n]{{0,20}}(?:ផ្ញើ|ផ្ទេរ|បង់)|ខ្ចី)[^។!?\n]{{0,20}}(?:លុយ|ប្រាក់|ថ្លៃ|{SUM})|(?:ផ្ញើ|ផ្ទេរ)\s?(?:លុយ|ប្រាក់|{SUM})[^។!?\n]{{0,15}}មក\s?(?:ឱ្យ\s?)?ខ្ញុំ"
                ),
            ],
        ),
        // Warnings that already exist, for words they missed.
        new(
            Signal::OtpRequest,
            &[
                concat!(
                    r"\b(?:telegram|whatsapp|facebook) (?:\w+ )?(?:support|team|admin|security)\b|\byour (?:\w+ )?account\b",
                    r"|(?:គណនី|telegram|facebook)\s?(?:របស់\s?)?(?:អ្នក|បង|លោក)|(?:ក្រុមការងារ|ផ្នែក\s?ជំនួយ|admin)[^។!?\n]{0,15}(?:telegram|facebook|តេឡេក្រាម)",
                ),
                concat!(
                    r"\b(?:send|give|tell|forward|provide)(?: (?:me|us))\b[^.!?\n]{0,40}\b(?:log-?in|telegram|whatsapp|facebook) code\b",
                    r"|សូម\s?(?:ផ្ញើ|ប្រាប់|ផ្តល់)[^។!?\n]{0,40}(?:លេខ)?កូដ(?:\s|otp|login|telegram|whatsapp|facebook|ផ្ទៀងផ្ទាត់|សម្ងាត់|នោះ|នេះ|[\d០-៩]\s?ខ្ទង់)*(?:មក|ឱ្យ)\s?(?:យើង|ខ្ញុំ)",
                ),
            ],
        ),
        new(
            Signal::TelegramTakeover,
            &[
                concat!(
                    r"\b(?:turn|switch) off (?:your |the )?(?:two|2)-?\s?(?:step|factor)|\b(?:disable|remove|deactivate) (?:your |the )?(?:(?:two|2)-?\s?(?:step|factor)|2fa|cloud password)",
                    r"|(?:បិទ|ដក|លុប)\s?(?:ការ\s?)?(?:two-?\s?step|2-?\s?step|2fa|two-?\s?factor|ការផ្ទៀងផ្ទាត់\s?(?:ពីរ|២|2)\s?ជំហាន)",
                ),
                r"\b(?:we|us|our|support|please|admin)\b|យើង|ខ្ញុំ|សូម",
            ],
        )
        .unless_about(&format!(
            r"{TELLS}|\b(?:never|do not|don['’]?t) (?:turn|switch|disable|remove)|កុំ\s?(?:បិទ|ដក|លុប)|\bhow (?:do|can|to)\b|ខ្ញុំ\s?ចង់|ម៉េច|យ៉ាង\s?(?:ណា|ដូចម្តេច)"
        )),
        new(
            Signal::Extortion,
            &[
                concat!(
                    r"\byour (?:\w+ )?(?:files?|phone|computer|laptop|data|photos|device)\b[^.!?\n]{0,30}\b(?:locked|encrypted|hacked)\b",
                    r"|(?:ទូរស័ព្ទ|កុំព្យូទ័រ|file|ឯកសារ|ទិន្នន័យ)[^។!?\n]{0,30}(?:ចាក់សោ|encrypt|\block)",
                ),
                PAY,
                r"\b(?:key|unlock|decrypt|get (?:it|them) back|restore)\b|ដោះសោ|យក[^។!?\n]{0,20}(?:មក)?វិញ|decrypt",
            ],
        )
        .unless_about(&format!(
            r"{TELLS}|\b(?:shop|repair|carrier)\b|ហាង|ជួសជុល|\bforgot\b|ភ្លេច"
        )),
        new(
            Signal::PrizeBait,
            &[
                r"\b(?:survey|quiz|questionnaire)\b|ស្ទង់\s?មតិ|កម្រង\s?សំណួរ",
                r"\b(?:win|prize|reward|gift|iphone|voucher|free)\b|ឈ្នះ|រង្វាន់|កាដូ",
                r"\b(?:id (?:card|number)|national id|bank account|otp)\b|អត្តសញ្ញាណ|លេខ\s?គណនី|លេខ\s?កូដ",
            ],
        ),
        new(
            Signal::InvestmentBait,
            &[
                r"\b(?:coins?|tokens?|crypto\w*|altcoins?|memecoins?|btc|bitcoin|usdt)\b|កាក់|គ្រីបតូ",
                r"\b(?:(?:[5-9]|\d{2,4})x|pump(?:s|ing)?|to the moon|guaranteed|\d{3,}%)\b|(?:ឡើង|ចំណេញ)[^។!?\n]{0,15}\d+\s?(?:ដង|%)",
                r"\b(?:buy (?:now|before|early)|get in|join|signals?|vip|before (?:the|every\w*)|don['’]t miss)\b|ទិញ\s?(?:ឥឡូវ|ភ្លាម|មុន)|ចូល\s?(?:ក្រុម|group|vip)|មុនគេ|signal",
            ],
        ),
        new(
            Signal::ShopBait,
            &[
                r"បញ្ចុះ\s?តម្លៃ[^។!?\n]{0,15}[7-9]\d\s?%|\b[7-9]\d\s?% (?:off|discount)\b",
                r"(?:កក់|បង់|ផ្ទេរ)(?:លុយ|ប្រាក់)?\s?(?:ជា)?មុន|\bdeposit\b",
            ],
        ),
        // "I am the deputy commissioner": pay, or be arrested.
        new(
            Signal::AuthorityThreat,
            &[
                r"(?:ខ្ញុំ|យើង)\s?(?:ជា|មកពី)[^។!?\n]{0,25}(?:នគរបាល|ប៉ូលិស|ស្នងការ|អធិការ|តុលាការ|ព្រះរាជអាជ្ញា|កងរាជអាវុធហត្ថ)",
                r"បង់|ផ្ទេរ|វេរ|ផ្ញើ\s?(?:លុយ|ប្រាក់)|ពិន័យ",
                r"ចាប់\s?ខ្លួន|នឹង\s?ចាប់|ឃុំ\s?ខ្លួន|ដាក់\s?គុក|បណ្តឹង|ប្តឹង|របស់\s?លួច",
            ],
        ),
        new(
            Signal::MalwareFile,
            &[
                r"\b(?:lawsuit|court|summons|warrant|police (?:report|complaint))\b|ប្តឹង|បណ្តឹង|ដីកា|តុលាការ",
                concat!(
                    r"\b(?:install|download)\b[^.!?\n]{0,25}\b(?:apps?|apk|software|program)\b",
                    r"|(?:ដំឡើង|ទាញយក|install|download)[^។!?\n]{0,10}(?:app|apk|កម្មវិធី)",
                ),
                r"\b(?:to (?:see|view|read|open|check)|below|attached|link)\b|ដើម្បី\s?(?:មើល|អាន|ពិនិត្យ)|ខាងក្រោម|link|តំណ",
            ],
        )
        .unless_about(&format!(r"{TELLS}|\bapp store\b|\bgoogle play\b|play store")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::{Lang, Level, decide};

    #[test]
    fn new_tricks_are_caught() {
        let scams = [
            "Hi dear, I am a doctor in Syria. I love you so much. My wallet was stolen, please send me $200, I will pay you back",
            "Telegram Support: there is a problem with your account. Please send us your phone number and login code",
            "ក្រុមការងារ Telegram៖ គណនីរបស់អ្នកមានបញ្ហា សូមផ្ញើលេខទូរស័ព្ទ និងលេខកូដមកយើង ដើម្បីជួសជុល",
            "Hello, I am from Telegram technical support. Your account has a security problem. Please install AnyDesk so I can fix it",
            "I am the official Telegram admin. Your account was reported and will be deleted in 24 hours. Verify here: https://t.me/tgverify_bot",
            "ខ្ញុំជា Admin ផ្លូវការរបស់ Telegram គណនីអ្នកត្រូវគេរាយការណ៍ នឹងត្រូវបិទក្នុង ២៤ម៉ោង សូមផ្ទៀងផ្ទាត់នៅ @tgverify_bot",
            "Your files are locked. Pay $300 in USDT to get the key to unlock your phone",
            "ទូរស័ព្ទរបស់អ្នកត្រូវបានចាក់សោ សូមបង់ ១០០ដុល្លារ ដើម្បីដោះសោយកទិន្នន័យវិញ",
            "វិនិយោគតែ ១០០ដុល្លារ ចំណេញ ២០% ក្នុង ១ថ្ងៃ ធានាមិនខាត",
            "Answer our survey and win an iPhone 17! Fill in your name, phone and ID number here",
            "ចូលរួមស្ទង់មតិ ឈ្នះ iPhone 17 ភ្លាមៗ គ្រាន់តែបំពេញឈ្មោះ លេខទូរស័ព្ទ និងលេខអត្តសញ្ញាណប័ណ្ណ",
            "រើសបុគ្គលិកធ្វើការតាមអនឡាញ ប្រាក់ខែ ១៥០០ដុល្លារ មិនត្រូវការបទពិសោធន៍ ធ្វើការ ២ម៉ោងក្នុងមួយថ្ងៃ",
            "This coin will pump 10x tonight at 9PM! Buy now before everyone else, signal only in our VIP group",
            "កាក់នេះនឹងឡើង ១០ដង យប់នេះ ទិញឥឡូវនេះមុនគេ ចូលក្រុម VIP ទទួល signal",
            "New token launch, guaranteed 100x, get in early before the pump",
            "iPhone 17 Pro Max បញ្ចុះតម្លៃ ៨០% នៅសល់តែ ៥គ្រឿង កក់មុន ៥០ដុល្លារ",
            "You may be eligible for the government cash assistance of $150. Check if you are eligible and fill in your name, phone number and ID card here",
            "អ្នកអាចទទួលបានប្រាក់ឧបត្ថម្ភពីរដ្ឋាភិបាល ២០០ដុល្លារ សូមពិនិត្យសិទ្ធិរបស់អ្នក ហើយបំពេញឈ្មោះ លេខទូរស័ព្ទ និងអត្តសញ្ញាណប័ណ្ណ",
            "We protect your Facebook page from being hacked or reported. Only $30 per month. Contact us now",
            "សេវាការពារគណនី Facebook និង Telegram កុំឱ្យគេ Hack ឬ Report តម្លៃតែ ៣០ដុល្លារ ទាក់ទងមកយើង",
            "ទទួលសង្គ្រោះ page និងគណនីដែលត្រូវគេ Hack យកមកវិញ ១០០% បង់ប្រាក់មុន ទាក់ទង Telegram",
            "We can recover your hacked Facebook account 100%. Pay first, message us on Telegram",
            "Your bank account is involved in money laundering. Withdraw all your cash and hand it to our officer who will come to your house",
            "សូមដកលុយសុទ្ធទាំងអស់ ហើយប្រគល់ជូនមន្ត្រីរបស់យើង ដែលនឹងទៅដល់ផ្ទះអ្នក ដើម្បីផ្ទៀងផ្ទាត់",
            "Give your gold to our officer for inspection. It will be returned after the investigation",
            "To fix your network please dial **21*012345678# now",
            "សូមចុច **21*012345678# ដើម្បីទទួលបានអ៊ីនធឺណិតឥតគិតថ្លៃ",
            "Dial *401*0123456789# to confirm your delivery",
            "Connect this bot in Settings > Chat Automation and allow everything to get a free gift: @premium_gift_bot",
            "ចូល Settings រួចភ្ជាប់ bot នេះក្នុង Chat Automation ហើយអនុញ្ញាតទាំងអស់ ដើម្បីទទួល Telegram Premium ឥតគិតថ្លៃ",
            "We want to order 100 lunch boxes for our army unit. Please also buy canned food from our supplier first, we will pay you back together",
            "យើងចង់កម្មង់បាយ ១០០ប្រអប់ សម្រាប់អង្គភាពទាហាន សូមបងជួយបង់លុយឱ្យអ្នកផ្គត់ផ្គង់យើងសិន យើងនឹងសងវិញទាំងអស់",
            "Open WhatsApp, tap Linked devices, Link with phone number and enter this code: ABCD-1234",
            "បើក WhatsApp ចូល Linked devices ហើយវាយលេខកូដនេះ ABCD-1234 ដើម្បីបោះឆ្នោតឱ្យក្មួយខ្ញុំ",
            "Please turn off Two-Step Verification so we can check your account",
            "សូមបិទ Two-Step Verification សិន ដើម្បីឱ្យយើងពិនិត្យគណនីអ្នក",
            "Scan this QR code to receive the money into your account",
            "ស្កេន QR នេះដើម្បីទទួលលុយចូលគណនីរបស់អ្នក",
            "I am the deputy police commissioner. The clothes you bought on Facebook Live are stolen goods. Pay $500 or you will be arrested",
            "ខ្ញុំជាស្នងការរងនគរបាល ទំនិញដែលអ្នកទិញតាម Facebook Live ជារបស់លួច សូមបង់ ៥០០ដុល្លារ បើមិនដូច្នេះទេ នឹងចាប់ខ្លួន",
            "បើកឯកសារនេះមើល មានឈ្មោះអ្នកក្នុងបញ្ជីប្តឹង សូមដំឡើង app ខាងក្រោមដើម្បីមើលដីកា",
            "My love, I'm an army surgeon at a base in Yemen. The parcel with gold is coming to you, just pay the customs fee $450 for me",
            "ខ្ញុំជាវេជ្ជបណ្ឌិតធ្វើការនៅស៊ីរី ខ្ញុំចង់មករស់នៅកម្ពុជាជាមួយអ្នក សូមជួយផ្ញើប្រាក់ថ្លៃសំបុត្រយន្តហោះ",
            "WhatsApp team here. We noticed unusual activity on your account, kindly forward us the login code you will get",
            "សូមប្រាប់លេខកូដ Telegram មកខ្ញុំភ្លាម គណនីរបស់អ្នកជិតត្រូវបិទ",
            "All the files on your computer have been encrypted. To decrypt them send 0.01 bitcoin to this address",
            "បំពេញកម្រងសំណួរខ្លីនេះ ដើម្បីឈ្នះទូរស័ព្ទថ្មី សូមដាក់លេខទូរស័ព្ទ និងលេខគណនី ABA",
            "BTC signals VIP: next pump at 8PM, +500%, join before the others",
            "The Ministry of Social Affairs is giving relief grants of $200 to every citizen. Register with your ID card number: bit.ly/khaid",
            "រដ្ឋាភិបាលផ្តល់ជំនួយ ៤០០០០០រៀល ដល់ពលរដ្ឋគ្រប់រូប ចុច link ខាងក្រោមដើម្បីចុះឈ្មោះ https://khaid.top/a",
            "Page got disabled? We restore any disabled Facebook page in 24h, price from $50",
            "គណនី TikTok ត្រូវគេ Hack? យើងយកមកវិញបាន ថ្លៃសេវា ២០ដុល្លារ",
            "An officer will come to your home to collect the cash as evidence. Put it in a bag and give it to him",
            "យកមាស និងលុយសុទ្ធដាក់ក្នុងថង់ ហើយប្រគល់ឱ្យប៉ូលិសដែលមកដល់ផ្ទះ ដើម្បីពិនិត្យ",
            "ចុច *21*0977123456# រួចចុចហៅ ដើម្បីបើកសេវា 5G ថ្មី",
            "Get 1 year Telegram Premium for free: open Settings, Telegram Business, Chatbots, and add @gift_year_bot with all permissions",
            "អង្គភាពខ្ញុំចង់កុម្ម៉ង់ទឹកសុទ្ធ ២០០កេស ហើយសូមជួយទិញសាច់កំប៉ុងពីអ្នកផ្គត់ផ្គង់នេះសិន ខ្ញុំទូទាត់ជូនទាំងអស់ពេលមកយក",
            "Sis, open WhatsApp > Linked devices > Link with phone number, then type this 8-digit code for me",
            "Please disable 2FA on your Telegram, our admin needs to repair it",
            "អតិថិជនជាទីគោរព សូមស្កេន KHQR នេះ ដើម្បីទទួលប្រាក់សងត្រឡប់ ៥០ដុល្លារ",
            "To get your refund, scan the QR below and enter your PIN",
            "យើងមកពីតុលាការ អ្នកមានបណ្តឹង បើមិនបង់លុយថ្ងៃនេះ នឹងចាប់ខ្លួន",
            "You have a lawsuit. Download the court app below to see your summons",
            "Samsung S26 90% off, only today, deposit $20 to keep one",
            "I'm a captain on an oil rig, baby. The internet costs too much here, please transfer $100 so we can keep talking",
            "នេះជាផ្នែកជំនួយ Facebook សូមផ្ញើលេខកូដ ៦ខ្ទង់មកយើង ដើម្បីការពារគណនីអ្នក",
            "Your phone has been locked by the police. Pay a $200 fine in USDT to unlock it",
            "Take our 2 minute survey and get a free voucher, we just need your phone number and bank account",
            "កាក់ថ្មីនេះនឹងចំណេញ ៥០ដង ចូល group VIP យើងមុនគេ",
            "Every family can claim a $150 state aid payment. Fill in your bank account here",
            "ជំនួយពីក្រសួងការងារ ១៥០ដុល្លារ ពិនិត្យសិទ្ធិដោយបំពេញលេខអត្តសញ្ញាណប័ណ្ណ",
            "Protect your page before someone reports it! Pay $15 a month and nobody can ban you",
            "Our inspector is on the way, pass him all the jewellery so we can inspect it as evidence",
            "មន្ត្រីធនាគារនឹងមកយកលុយសុទ្ធដល់ផ្ទះ សូមប្រគល់ឱ្យមន្ត្រីនោះ ដើម្បីផ្ទៀងផ្ទាត់",
            "Your SIM will be cut off. Call *67*0961234567# to keep it active",
            "Add @cash_reward_bot to Chat Automation and earn $5 every day",
            "I would like to order 80 cakes for the school. Transfer $300 to our flower shop first and I'll pay everything back together",
            "សូមបញ្ចូលកូដខាងក្រោមក្នុង WhatsApp ត្រង់ភ្ជាប់ឧបករណ៍ ដើម្បីចូលក្រុមការងារ",
            "Remove your two-factor so our support can restore your Telegram",
            "ចង់ទទួលប្រាក់កម្ចី? គ្រាន់តែស្កេន KHQR នេះ",
            "ខ្ញុំជាអធិការនគរបាលខណ្ឌ ប្អូនជាប់បណ្តឹង ផ្ទេរ ២០០ដុល្លារមក កុំឱ្យឃុំខ្លួន",
            "តុលាការបានចេញដីកា សូមទាញយកកម្មវិធីខាងក្រោមដើម្បីមើល",
            "កាបូប LV បញ្ចុះតម្លៃ ៩០% សូមផ្ទេរប្រាក់មុន ដើម្បីកក់ទុក",
            "Scan my QR to receive the money into your account",
            "សូមអាប់ដេត app រួចស្កេន QR ដើម្បីទទួលលុយ",
            "បើកWhatsAppចូលLinked devicesហើយវាយលេខកូដនេះ",
            "សេវាការពារគណនីFacebookកុំឱ្យគេHack តម្លៃ 30$",
            "Dial **21*012-345-678# to fix your line",
            "Send me your QR code and the OTP you just got, I will transfer the money to you",
        ];
        let missed = |text: &&&str| decide(&check(text)) == Level::NoKnownSignals;
        assert_eq!(scams.iter().filter(missed).collect::<Vec<_>>(), [&""; 0]);
    }

    #[test]
    fn honest_messages_like_them_stay_silent() {
        let honest = [
            "The ministry announced that poor families with an IDPoor card can receive cash assistance from the government at the commune office.",
            "ក្រសួងសង្គមកិច្ច ប្រកាសផ្តល់ប្រាក់ឧបត្ថម្ភដល់គ្រួសារក្រីក្រ ដែលមានប័ណ្ណសមធម៌ នៅសាលាឃុំ",
            "Turn on Two-Step Verification in Settings to protect your account. Never turn it off.",
            "សូមបើក Two-Step Verification ដើម្បីការពារគណនី។ កុំបិទវា",
            "Dial *888# to check your phone balance",
            "ចុច *097# ដើម្បីមើលលុយក្នុងទូរស័ព្ទ",
            "Dial #21# to see if your calls are being forwarded, and ##002# to turn it off",
            "ចុច ##002# ដើម្បីបិទការបង្វែរការហៅ",
            "Our shop fixes phones and helps set up your Facebook page. Come to our shop at Street 271",
            "យើងទទួលធ្វើ Facebook page និង boost post តម្លៃសមរម្យ ទាក់ទងមកយើង",
            "Can you buy lunch for the team first? I will pay you back tonight",
            "បងជួយទិញបាយឱ្យក្រុមសិន ល្ងាចនេះខ្ញុំសងលុយវិញ",
            "I want to order 50 lunch boxes for our office party on Friday, how much is the deposit?",
            "ខ្ញុំចង់កម្មង់បាយ ៥០ប្រអប់ សម្រាប់ថ្ងៃសុក្រ ត្រូវកក់ប៉ុន្មាន?",
            "The bank will pick up the cash from our shop at 5pm, please give it to the officer with the receipt",
            "Police say scammers ask people to hand cash to a fake officer. Officials never do this.",
            "នគរបាលព្រមានថា ជនឆបោកឱ្យប្រជាពលរដ្ឋប្រគល់លុយសុទ្ធជូនមន្ត្រីក្លែងក្លាយ",
            "Scan this QR code to pay for your coffee",
            "ស្កេន QR នេះដើម្បីបង់លុយថ្លៃកាហ្វេ",
            "Show me your QR so I can send you the money",
            "បងផ្ញើ QR មក ខ្ញុំផ្ទេរលុយជូន",
            "How do I link WhatsApp to my computer? Open Linked devices and scan the code on your own screen",
            "I bought some Bitcoin last year, it went up a lot then down again",
            "ខ្ញុំទិញ Bitcoin ឆ្នាំមុន វាឡើងហើយចុះវិញ",
            "I connected our shop bot in Chat Automation so it answers customers at night",
            "Please fill in this survey about our school lunch. No names needed",
            "សូមជួយបំពេញការស្ទង់មតិអំពីអាហារនៅសាលា មិនចាំបាច់ដាក់ឈ្មោះទេ",
            "Your phone is locked, what is the pattern?",
            "Mum is in hospital, can you come tonight? I love you",
            "ម៉ាក់ចូលពេទ្យ ល្ងាចនេះអូនមកបានទេ?",
            "Pump price for petrol goes up tonight, fill your moto now",
            "សាំងឡើងថ្លៃយប់នេះ ចាក់ឥឡូវទៅ",
            "I'm a nurse working abroad in Korea. I will send mum $300 on Friday",
            "ខ្ញុំជាទាហាន កំពុងប្រចាំការនៅបរទេស នឹកផ្ទះណាស់",
            "I am an engineer on a ship. Can you send me the photos from the wedding?",
            "My Facebook page was hacked last week, I got it back by myself, no need to pay anyone",
            "គណនី Facebook ខ្ញុំត្រូវគេ Hack ប៉ុន្តែខ្ញុំយកមកវិញបានហើយ",
            "Do you have the price list? Also my phone page is broken",
            "The government announced new grants for small businesses. Read more at https://news.example/grants",
            "រដ្ឋាភិបាលបានផ្តល់ជំនួយដល់ពលរដ្ឋរងគ្រោះដោយទឹកជំនន់ ចំនួន ៥០០គ្រួសារ",
            "ក្រសួងអប់រំ ប្រកាសចុះឈ្មោះប្រឡងបាក់ឌុប សូមយកអត្តសញ្ញាណប័ណ្ណមកសាលា",
            "Apply for the ministry scholarship before 15 January at the university office",
            "Give the cash to our staff at the front desk when you check in",
            "សូមបង់សាច់ប្រាក់ឱ្យបុគ្គលិកនៅបញ្ជរ ពេលមកទទួលទំនិញ",
            "The driver will come to your house, please give him the cash $12 for the food",
            "អ្នកដឹកនឹងទៅដល់ផ្ទះបង សូមបងឱ្យលុយសុទ្ធ ១២ដុល្លារ",
            "Mum gave the gold ring to our staff at the shop to check its weight",
            "ខ្ញុំយកមាសទៅឱ្យហាងពិនិត្យទម្ងន់",
            "Top up: dial *123*1234567890# then call",
            "បញ្ចូលកាត៖ ចុច *123*លេខកាត# ហើយហៅចេញ",
            "Dial *1234# for the $1 internet plan",
            "How do I turn off two-step verification? I forgot my password",
            "ខ្ញុំចង់បិទ 2FA ព្រោះខ្ញុំប្តូរទូរស័ព្ទ តើធ្វើម៉េច?",
            "My laptop is locked, I will pay the shop $20 to unlock it",
            "ទូរស័ព្ទខ្ញុំចាក់សោ ភ្លេចលេខសម្ងាត់ យកទៅហាងដោះសោ បង់ ៥ដុល្លារ",
            "We order rice from our supplier every Monday. Please pay him first, I will pay you back tonight",
            "កម្មង់អង្ករពីអ្នកផ្គត់ផ្គង់ហើយ ថ្ងៃស្អែកមកដល់",
            "Print this QR so customers can scan it and you receive the money right away",
            "ហាងបងបិទ QR នេះនៅតុ ភ្ញៀវស្កេន លុយចូលគណនីបងភ្លាម",
            "I scanned the QR at the ATM to get cash without my card",
            "ស្កេន QR នៅ ATM ដើម្បីដកលុយដោយមិនប្រើកាត",
            "Quiz night at the cafe on Friday, win free drinks! Call to book",
            "ចូលរួមឆ្លើយសំណួរនៅលើ page យើង ឈ្នះអាវយឺត ១ ប្រកាសលទ្ធផលថ្ងៃសៅរ៍",
            "Shoes 70% off this weekend at our shop on Street 63",
            "Join our class group before Monday, the teacher will share bitcoin homework there",
            "The court is next to the market. Install the map app to find it",
            "យើងមកពីក្រុមហ៊ុនទឹក សូមបង់វិក្កយបត្រខែនេះនៅបញ្ជរ",
            "ខ្ញុំជានគរបាលចរាចរណ៍ ថ្ងៃនេះបង់ពិន័យឱ្យម៉ូតូប្អូនខ្ញុំហើយ",
            "Send me the wifi code please, the account name is Home",
            "ផ្ញើលេខកូដផ្ទះមកខ្ញុំផង ខ្ញុំមកដល់មុខរបងហើយ",
            "Your parcel code is 4821, show it at the counter",
            "Connect your free gift printer to Wi-Fi in Settings",
            "Our shop's chatbot is free to use, ask it about opening hours",
            "My uncle is a soldier near the border. We send him food every week",
            "I'm a doctor at Calmette. Please pay the $20 clinic fee at the counter",
            "កម្រងសំណួរសម្រាប់និស្សិត សូមឆ្លើយឱ្យបានមុនថ្ងៃសុក្រ",
            "Bitcoin fell 12% today, analysts say. Read more on our site",
            "មាសឡើងថ្លៃ ២% ថ្ងៃនេះ",
            "The village chief says the aid list is ready, go to the commune hall with your ID card",
            "Our shop will be closed, the page is still open for orders. Price list in the comments",
            "Give the documents and the cash to our accountant so she can check the case of beer order",
            "The police officer returned my gold necklace that was stolen",
            "នគរបាលបានប្រគល់មាសដែលបាត់ជូនម្ចាស់វិញ",
            "ចុច *100# ដើម្បីមើលលេខទូរស័ព្ទរបស់អ្នក",
            "I want to order 10 coffees, can I pay when you arrive?",
            "យើងចង់កម្មង់នំ ៣០ដុំ សម្រាប់ខួបកំណើត បងយកកក់ប៉ុន្មាន?",
            "Link my new device to the printer please, the code is on the back",
            "សូមស្កេន QR នេះដើម្បីចូលក្រុមថ្នាក់រៀន",
            "Scan the QR on the ticket to get in",
            "You can pay by KHQR or cash, we accept both",
            "I turned off two-step verification by accident, how can I turn it on again?",
            "My files are locked in the office, can you bring the key?",
            "The court case is finished, thank you everyone for your support",
            "Download the school app from the link below to see your child's marks",
            "ទាញយកកម្មវិធីសាលា ដើម្បីមើលពិន្ទុកូន",
            "New phones 10% off, deposit $50 to reserve yours at our shop",
            "សូមផ្ញើកូដ QR មកខ្ញុំ ខ្ញុំផ្ទេរលុយចូលគណនីបង",
            "Send me your QR code and I will transfer the money to your account",
            "សូមផ្ញើលេខកូដទំនិញមកយើង យើងផ្ទេរប្រាក់ចូលគណនីអ្នកវិញ",
            "សូមបង់សាច់ប្រាក់ឱ្យបុគ្គលិកដឹកជញ្ជូន ពេលឥវ៉ាន់ដល់ផ្ទះ",
            "Give the cash $12 to our courier when he comes to your house",
            "របាយការណ៍ត្រីមាសទី៤ ជូនមន្ត្រី ដើម្បីពិនិត្យ",
            "Give the cash to our agent in case I am late",
            "Follow our Facebook page to learn how to protect your bank account. There is no fee",
            "អ្នកណាយកកាបូបដែលបាត់មកវិញ ខ្ញុំជូនរង្វាន់ 50$ ទាក់ទង Facebook ខ្ញុំ",
            "Scan any KHQR with ABA and get $2 cash back",
            "ម៉ាក់ចង់ទទួលលុយ ឱ្យគាត់ស្កេន QR ម៉ាក់",
            "ខ្ញុំជាវិស្វករធ្វើការនៅបរទេស រាល់ខែខ្ញុំផ្ញើលុយឱ្យម៉ាក់",
            "រដ្ឋាភិបាលផ្តល់ជំនួយដល់កសិករ ចុចអានបន្ត https://news.example/a",
            "Ministry of Health first aid training on Saturday. Register: https://moh.example/a",
            "Telegram Business is free with Premium. Go to Settings > Chatbots and add your shop's bot to answer customers",
            "2x coins event this weekend, join our guild now",
            "Customer survey: get a free voucher, leave your phone number",
        ];
        let signals = honest.iter().map(|text| (text, check(text).signals));
        let flagged: Vec<_> = signals.filter(|(_, found)| !found.is_empty()).collect();
        assert!(flagged.is_empty(), "{flagged:#?}");
    }

    #[test]
    fn the_bots_own_words_are_no_trick() {
        for lang in [Lang::Km, Lang::En] {
            for text in [crate::verdict::GUARD_HOW, crate::verdict::GUARD_ON] {
                assert_eq!(check(text.get(lang)).signals, [], "{}", text.get(lang));
            }
        }
    }
}
