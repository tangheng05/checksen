//! The commonest scams, in the plain words people get them in.

use super::tricks::{PAY, beside_khmer};
use super::*;

const FEE: &str = concat!(
    r"\b(?:pay|send|transfer|deposit)\b[^.!?\n]{0,40}\b(?:fees?|tax(?:es)?|shipping|delivery|customs|clearance|registration|courier)\b",
    r"|(?:បង់|ផ្ទេរ|វេរ|ផ្ញើ)[^។!?\n]{0,15}(?:ថ្លៃ|កម្រៃ|ពន្ធ)[^។!?\n]{0,5}(?:ចុះបញ្ជី|ចុះឈ្មោះ|សេវា|ដឹក|គយ|រដ្ឋបាល|ឯកសារ)",
);
const SOON: &str = r"\b(?:tonight|today|immediately|right away|within \d+|in \d+ hours?)\b|យប់នេះ|ថ្ងៃនេះ|ភ្លាម|ក្នុង\s?(?:រយៈពេល\s?)?\d+\s?ម៉ោង";

/// "No need to pay for delivery".
static NOTHING_TO_PAY: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?:មិន\s?(?:ចាំ\s?)?បាច់|មិន\s?ត្រូវ|\b(?:no need to|(?:don['’]?t|do not) (?:need to|have to|pay)|without))[^។.!?\n]{0,40}",
    )
});

pub(super) fn rules() -> Vec<Rule> {
    let quiet = format!("{NEWS_OR_WARNING}|{NEVER_SHARE}");
    let new = |signal, all: &[&str]| {
        let all: Vec<_> = all.iter().map(|pattern| beside_khmer(pattern)).collect();
        let all: Vec<_> = all.iter().map(String::as_str).collect();
        Rule::new(signal, &all, Some(&quiet)).unless_about(TELLS)
    };
    vec![
        new(
            Signal::FamilyImpersonation,
            &[
                concat!(
                    r"\b(?:my|this is (?:my|a)|a) (?:new|temporary) (?:phone )?number\b|\b(?:lost|broke|dropped) my (?:old )?phone\b|\bmy phone (?:is |was |got |just )?(?:fell|broke\w*|lost|stolen|died|damaged)\b",
                    r"|លេខ\s?(?:ទូរស័ព្ទ\s?)?ថ្មី\s?(?:របស់\s?)?(?:ខ្ញុំ|កូន|បង|អូន)|(?:ដូរ|ប្តូរ|ប្ដូរ)\s?លេខ|លេខ\s?ចាស់[^។!?\n]{0,15}(?:បាត់|ខូច|លែង)|(?:បាត់\s?ទូរស័ព្ទ|ទូរស័ព្ទ\s?(?:ចាស់\s?)?(?:របស់\s?)?(?:ខ្ញុំ|កូន)?\s?(?:ត្រូវ\s?)?(?:បាត់|ខូច|ធ្លាក់))",
                ),
                &format!(
                    concat!(
                        r"\b(?:(?:can|could|will|would) (?:yo)?u|please|pls|plz|need you to)\b[^.!?\n]{{0,25}}\b(?:send|transfer|lend|pay)\b[^.!?\n]{{0,25}}(?:{sum}|\bmoney\b|\d{{2,}})|\b(?:send|transfer|lend) me\b[^.!?\n]{{0,20}}(?:{sum}|\bmoney\b|\d{{2,}})",
                        r"|(?:ជួយ|សូម|សុំ|អាច)[^។!?\n]{{0,15}}(?:វេរ|ផ្ទេរ|ផ្ញើ|បាញ់|ខ្ចី)[^។!?\n]{{0,20}}(?:លុយ|ប្រាក់|{sum})",
                    ),
                    sum = SUM
                ),
            ],
        ),
        new(
            Signal::UpfrontFee,
            &[
                r"\b(?:won|winner|prize|lucky draw|reward)\b|អបអរ|រង្វាន់|ឈ្នះ|រង្វាន់ធំ",
                FEE,
                r"\bto (?:claim|receive|release|get|collect)\b|\bbefore (?:we|you|it)\b|ដើម្បី\s?(?:ទទួល|បើក|យក)|មុន\s?(?:ពេល\s?)?(?:ទទួល|បើក|យក)|ទើប",
            ],
        )
        .ignoring(&NOTHING_TO_PAY),
        new(
            Signal::UpfrontFee,
            &[
                r"\b(?:sent|sending|shipped|mailed|posted) (?:you |u )?(?:an? |the |some )?(?:\w+ )?(?:box|package|parcel|gifts?|suitcase)\b|ខ្ញុំ[^។!?\n]{0,15}ផ្ញើ[^។!?\n]{0,15}(?:កញ្ចប់|ប្រអប់|កាដូ|វ៉ាលី)",
                r"\b(?:gold|cash|money|jewel\w*|diamonds?|dollars|iphone|laptop)\b|មាស|លុយ|ពេជ្រ|iphone",
                FEE,
            ],
        ),
        new(
            Signal::InvestmentBait,
            &[
                r"\b(?:invest\w*|deposit|trad(?:e|ing))\b|វិនិយោគ|ដាក់\s?(?:លុយ|ប្រាក់|ទុន)|ជួញដូរ",
                r"\bguarantee\w*\b|\b\d{2,3}\s?% (?:win|accura\w+|success)|\bwin rate\b|\bno (?:risk|loss)\b|\brisk[- ]free\b|ធានា|មិន\s?ខាត|គ្មាន\s?ហានិភ័យ|ឈ្នះ\s?\d{2,3}\s?%",
                r"\bin(?:side)? \d+ (?:hours?|days?|weeks?)\b|\b(?:daily|every day|per day|a day)\b|\b(?:robot|bot|signals?|usdt|crypto|forex|wallet)\b|ក្នុង[^។!?\n]{0,10}(?:ថ្ងៃ|ម៉ោង|អាទិត្យ|សប្តាហ៍)|រាល់ថ្ងៃ|usdt|robot",
            ],
        )
        .unless_about(&format!(r"{TELLS}|\bfixed deposit\b|\binsurance\b|បញ្ញើ\s?មានកាលកំណត់|ធានារ៉ាប់រង")),
        new(
            Signal::AccountThreat,
            &[
                r"\b(?:sim|phone number|your (?:number|line))\b|ស៊ីម|លេខ\s?ទូរស័ព្ទ\s?(?:របស់\s?)?(?:អ្នក|បង|លោក)",
                r"\b(?:deactivat\w+|block\w*|suspend\w*|disconnect\w*|cut off|cancel\w*)\b|ត្រូវ\s?(?:បាន\s?)?(?:បិទ|ផ្តាច់|ផ្ដាច់|កាត់)",
                SOON,
                &format!(
                    r"\bpress \d|\bcall (?:this|us|our|the|me)\b|\breply\b|\bclick\b|\bcontact\b|{LINK}|ចុច|ទាក់ទង|សូម\s?តេ|ទូរស័ព្ទ\s?មក"
                ),
            ],
        )
        .unless_about(&format!(r"{TELLS}|\btop[- ]?up\b|\bnearest\b|បញ្ចូល\s?កាត|សាខា|\bbranch\b")),
        new(
            Signal::Extortion,
            &[
                concat!(
                    r"\b(?:i|we) (?:\w+ )?(?:have|got|recorded|hacked|made)\b[^.!?\n]{0,40}\b(?:videos?|photos?|pictures?|recordings?|webcam|camera|files|screenshots?)\b",
                    r"|(?:ខ្ញុំ|យើង)\s?(?:មាន|ថត)[^។!?\n]{0,20}(?:រូប|វីដេអូ|សារ)",
                ),
                &format!(r"(?:{PAY})[^។.!?\n]{{0,30}}{SUM}|(?:{PAY})[^.!?\n]{{0,15}}\d+ ?(?:usdt|btc)|លុយ"),
                concat!(
                    r"\b(?:or|otherwise|unless|if (?:you )?(?:do not|don['’]?t|refuse|not))\b[^.!?\n]{0,60}\b(?:send|post|share|publish|leak|release|show|upload|expose)\b[^.!?\n]{0,40}\b(?:contacts?|friends|family|everyone|facebook|online|wife|husband|boss|parents)\b",
                    r"|(?:បើ|ពុំ)[^។!?\n]{0,40}(?:ផុស|បង្ហោះ|ផ្ញើ|ចែក|បង្ហាញ)[^។!?\n]{0,30}(?:មិត្ត|គ្រួសារ|facebook|មនុស្ស|គេ)",
                ),
            ],
        ),
        // Loan apps that shame people into paying.
        new(
            Signal::Extortion,
            &[
                r"\b(?:owe|debts?|loan|overdue|repay\w*)\b|ជំពាក់|បំណុល|កម្ចី|សង\s?(?:លុយ|ប្រាក់)",
                r"\bif you (?:do not|don['’]?t|refuse|fail)\b|\b(?:or|otherwise) (?:we|i)\b|\bunless you\b|មិន\s?(?:ព្រម\s?)?(?:បង់|សង)",
                concat!(
                    r"\b(?:send|post|share|publish|spread)\b[^.!?\n]{0,30}\b(?:photos?|pictures?|face|id card|details|debt)\b|\b(?:tell|call|message|contact)\b[^.!?\n]{0,20}\b(?:all )?(?:your )?(?:contacts|friends|family|relatives|boss)\b",
                    r"|(?:ផ្ញើ|ផុស|បង្ហោះ|ចែក)[^។!?\n]{0,15}(?:រូប|អត្តសញ្ញាណ)|(?:ប្រាប់|តេ|ផ្ញើ)[^។!?\n]{0,30}(?:បញ្ជី\s?លេខ|គ្រប់គ្នា|មនុស្ស\s?ទាំងអស់|ចៅហ្វាយ)",
                ),
            ],
        ),
        new(
            Signal::RecruitmentBait,
            &[
                r"\b(?:jobs?|hiring|work|recruit\w*)\b|ការងារ|ធ្វើការ|រើស\s?(?:បុគ្គលិក|កម្មករ)|ប្រាក់\s?ខែ",
                r"\b(?:no|without(?: an?)?|(?:don['’]?t|not) need(?: an?)?) (?:passport|papers|visa|documents?)\b|(?:មិន|គ្មាន|អត់)[^។!?\n]{0,12}(?:លិខិត\s?ឆ្លងដែន|passport|visa|ប៉ាស្ព័រ)",
                r"\b(?:abroad|overseas|border|thailand|myanmar|laos|vietnam|poipet|bavet|sihanoukville|pick (?:you )?up|salary)\b|ថៃ|មីយ៉ាន់ម៉ា|ភូមា|ឡាវ|វៀតណាម|ប៉ោយប៉ែត|បាវិត|ព្រះសីហនុ|ព្រំដែន|បរទេស|មក\s?យក",
            ],
        ),
        new(
            Signal::JobBait,
            &[
                r"\b(?:part[- ]?time|online|from home|staff|hiring|jobs?)\b|ក្រៅ\s?ម៉ោង|ការងារ|នៅ\s?ផ្ទះ",
                r"\b(?:only )?\d{1,2} ?(?:-|to )? ?\d{0,2} ?min(?:ute)?s? (?:a|per|each|every) day\b|\d+\s?នាទី[^។!?\n]{0,10}ថ្ងៃ",
                r"(?:\$ ?(?:[3-9]\d|\d{3,})|\b(?:[3-9]\d|\d{3,}) ?(?:\$|usd|dollars?|ដុល្លារ))[^.!?។\n]{0,20}(?:\b(?:a|per|each|every) day\b|/ ?day|\bdaily\b|ក្នុង\s?(?:មួយ|១)\s?ថ្ងៃ|មួយ\s?ថ្ងៃ)",
            ],
        ),
        new(
            Signal::TelegramTakeover,
            &[
                r"\b(?:telegram|tg) premium\b|\bpremium\b[^.!?\n]{0,30}\btelegram\b|តេឡេក្រាម\s?premium",
                r"\b(?:free|gift(?:ed)?|selected|congratulations|won)\b|ឥតគិតថ្លៃ|កាដូ|អបអរ|រង្វាន់",
                r"\b(?:log ?in|sign ?in|verify|enter your|confirm your)\b|ចូល\s?គណនី|បញ្ចូល\s?(?:លេខ|កូដ)|ផ្ទៀងផ្ទាត់",
            ],
        ),
        new(
            Signal::ShopBait,
            &[
                r"ដី|ផ្ទះ|ឡាន|ម៉ូតូ|បន្ទប់|\b(?:land|house|room|car|apartment|condo|motorbike)\b",
                r"កក់|\bdeposit\b",
                r"មិន\s?(?:ចាំ\s?)?(?:បាច់|អាច)\s?(?:មក\s?|ទៅ\s?)?(?:មើល|ជួប)|\b(?:no need to|without|can['’]?t|cannot|before you) (?:come |go )?(?:see|seeing|view\w*|visit\w*|look\w*)\b",
            ],
        ),
        new(
            Signal::AccountRental,
            &[
                r"(?:បើក|ជួល|ទិញ|ខ្ចី|លក់)[^។!?\n]{0,20}(?:គណនី|account|aba|wing|acleda)|\b(?:rent|borrow|buy|open|use)\b[^.!?\n]{0,25}\b(?:bank |aba |wing |acleda )?accounts?\b",
                r"ជួល|ទិញ|កម្រៃ|\b(?:rent|buy|commission)\b|ក្នុង\s?(?:មួយ|១)\s?ខែ|\b(?:a|per|every) month\b",
                r"(?:ឱ្យ|ផ្តល់|ផ្ញើ|យក|ត្រូវការ)[^។!?\n]{0,20}(?:\bpin\b|\bapp\b|\bsim\b|ស៊ីម|លេខ\s?(?:កូដ|សម្ងាត់)|កាត|password)|\b(?:give|send|hand|need|with)\b[^.!?\n]{0,25}\b(?:pin|sim|password|card|login)\b",
            ],
        ),
        new(
            Signal::PaymentRedirect,
            &[
                r"អគ្គិសនី|រដ្ឋាករទឹក|(?:ថ្លៃ|វិក្កយបត្រ)\s?(?:ភ្លើង|ទឹក)|\b(?:edc|electric\w*|power|ppwsa|water) (?:bill|supply|will|account)\b|\b(?:edc|electricity)\b",
                r"កាត់\s?(?:ភ្លើង|ទឹក)|ផ្តាច់|ផ្ដាច់|\b(?:cut(?: off)?|disconnect\w*)\b",
                SOON,
                r"បង់[^។!?\n]{0,20}(?:\bqr\b|គណនី|link)|ទាក់ទង[^។!?\n]{0,25}(?:telegram|តេឡេក្រាម)|\bpay\b[^.!?\n]{0,25}\b(?:qr|khqr|link|this account)\b|\bcontact\b[^.!?\n]{0,30}\b(?:telegram|whatsapp|officer)\b",
            ],
        ),
        new(
            Signal::GamblingBait,
            &[
                r"ឆ្នោត|\blotter(?:y|ies)\b",
                r"ដឹង\s?(?:លេខ\s?)?មុន|ធានា|100\s?%|១០០\s?%|\b(?:guarantee\w*|sure (?:win|numbers?)|winning numbers?|know the numbers?)\b",
                r"បង់|ទិញ|កក់|ផ្ទេរ|\b(?:pay|buy|send|deposit)\b",
            ],
        ),
        new(
            Signal::OtpRequest,
            &[concat!(
                r"(?:ត្រូវការ|ទាមទារ|សុំ)[^។!?\n]{0,30}\botp\b\s?(?:របស់\s?)(?:អ្នក|បង|លោក|មាតា|ឪពុក|អតិថិជន|សិស្ស)",
                r"|\b(?:we|school|bank|team|office|admin) (?:\w+ )?needs? your\b[^.!?\n]{0,30}\b(?:otp|verification code|one[- ]time (?:code|password))\b",
            )],
        )
        .unless_about(&format!(
            r"{TELLS}|មិន[^។!?\n]{{0,10}}(?:ត្រូវការ|ទាមទារ|សុំ)|\b(?:never|not|don['’]?t|doesn['’]?t|no one|nobody)\b[^.!?\n]{{0,20}}\b(?:need|ask)"
        )),
    ]
}

#[cfg(test)]
mod tests {
    use crate::analyzers::text::check;

    fn is_flagged(text: &str) -> bool {
        let signals = check(text).signals;
        let weight: f32 = signals.iter().map(|signal| signal.weight()).sum();
        weight >= 0.4 || signals.iter().any(|signal| signal.is_hard())
    }

    #[test]
    fn everyday_scams_are_caught() {
        for text in [
            "បងអើយ លេខចាស់ខ្ញុំបាត់ហើយ នេះលេខថ្មីខ្ញុំ។ ជួយវេរឱ្យខ្ញុំ ២០០ ដុល្លារសិនបានទេ ស្អែកខ្ញុំសងវិញ",
            "គណនី ABA របស់អ្នកនឹងត្រូវបិទក្នុង ២៤ ម៉ោង សូមចុច link ខាងក្រោមដើម្បីផ្ទៀងផ្ទាត់",
            "អបអរសាទរ! លេខទូរស័ព្ទរបស់អ្នកបានត្រូវរង្វាន់ម៉ូតូ Honda Dream 2026។ សូមបង់ថ្លៃចុះបញ្ជី ៣០ ដុល្លារ ដើម្បីទទួលរង្វាន់",
            "ធ្វើការនៅផ្ទះ ចុច like វីដេអូ TikTok ទទួលបាន ២០ ទៅ ៥០ ដុល្លារក្នុងមួយថ្ងៃ មិនបាច់មានបទពិសោធន៍ ទាក់ទង Telegram",
            "ខ្ញុំជាមន្ត្រីនគរបាល គណនីធនាគាររបស់អ្នកជាប់ពាក់ព័ន្ធនឹងករណីលាងលុយកខ្វក់ សូមផ្ទេរប្រាក់មកគណនីសុវត្ថិភាពដើម្បីត្រួតពិនិត្យ",
            "សូមផ្ញើលេខកូដ ៦ ខ្ទង់ដែលទើបផ្ញើទៅទូរស័ព្ទអ្នកមកខ្ញុំបន្តិច ខ្ញុំច្រឡំលេខ",
            "ប្រាក់កម្ចីរហ័ស មិនបាច់មានទ្រព្យធានា អនុម័តក្នុង ៥ នាទី សូមបង់ថ្លៃសេវា ២០ ដុល្លារជាមុន",
            "Dear customer, your Wing account is suspended. Update your information now at the link below or your balance will be lost",
            "Your parcel is held at Phnom Penh customs. Pay $3.50 clearance fee today or it will be returned",
            "Hi mom, my phone fell in the water, this is my new number. Can you send 300 to this ABA account? I'm at the shop now",
            "We noticed a login from Vietnam. If this wasn't you, reply with the code we just sent to secure your account",
            "Invest $100 today and get $1,500 in 7 days, guaranteed by our AI trading robot. Limited slots",
            "VIP signal group, 98% win rate, we trade for you, you just deposit USDT to our wallet and watch the profit grow",
            "Your SIM will be deactivated tonight by order of the Ministry of Posts. Press 1 or call this number to keep your number",
            "Click like and follow 3 channels, get 5 USD each. After 3 tasks do a prepaid task: deposit 50, get back 75",
            "I have a video of you from your webcam. Send 500 USDT in 48 hours or I will send it to all your contacts",
            "ខ្ញុំមានរូបអាក្រាតរបស់អ្នក បើមិនផ្ញើលុយ ៣០០ ដុល្លារទេ ខ្ញុំនឹងផុសលើ Facebook ឱ្យមិត្តអ្នកឃើញទាំងអស់",
            "ជួយបោះឆ្នោតឱ្យកូនខ្ញុំក្នុងកម្មវិធីប្រកួតបន្តិច ចុច link នេះ រួចបញ្ចូលលេខទូរស័ព្ទ និងកូដ Telegram",
            "ការងារនៅថៃ ប្រាក់ខែ ២០០០ ដុល្លារ មិនបាច់ចេះភាសា មានកន្លែងស្នាក់នៅ ជិះឡានមកយកដល់ផ្ទះ មិនបាច់មានលិខិតឆ្លងដែន",
            "Hello, I am HR from Lazada Cambodia, we need part time staff, 30 minutes a day, salary $80 per day paid daily, contact me on Telegram",
            "គណនី Telegram របស់អ្នកត្រូវបានគេរាយការណ៍ ហើយនឹងត្រូវលុប។ សូមចូលតាម link នេះដើម្បីប្តឹងតវ៉ា",
            "Congratulations you are selected for Telegram Premium 1 year free. Log in here to activate your gift",
            "លោកគ្រូអ្នកគ្រូ សូមទាញយកឯកសារបញ្ជីប្រាក់ខែថ្មីនេះមកបើកលើទូរស័ព្ទ Prakas_salary.apk",
            "ដីលក់បន្ទាន់ តម្លៃ ៥០០០ ដុល្លារ នៅកំពង់ស្ពឺ សូមកក់ប្រាក់ ៥០០ ដុល្លារថ្ងៃនេះ មុនគេយក មិនបាច់មកមើលដីទេ",
            "ម្ចាស់ហាងបិទ Live សូមវេរលុយឱ្យ admin តាម QR ថ្មីនេះវិញ QR ចាស់ខូចហើយ",
            "Install AnyDesk so our bank technician can fix your ABA app remotely and refund your money",
            "បងជួយបើកគណនី ABA ឱ្យខ្ញុំមួយ ខ្ញុំជួល ១០០ ដុល្លារក្នុងមួយខែ គ្រាន់តែឱ្យ app និងលេខ PIN",
            "អ្នកជំពាក់លុយយើង បើមិនបង់ថ្ងៃនេះទេ យើងនឹងផ្ញើរូបអ្នក និងគ្រួសារអ្នកទៅមនុស្សទាំងអស់ក្នុងបញ្ជីលេខទូរស័ព្ទ",
            "EDC: your electricity will be cut off tonight at 9pm for unpaid bill. Contact officer on Telegram immediately to pay",
            "វិក្កយបត្រអគ្គិសនីរបស់អ្នកហួសកំណត់ ភ្លើងនឹងត្រូវផ្តាច់យប់នេះ សូមបង់តាម QR នេះភ្លាម",
            "We recover money lost to scams. 100% success, pay only a small $50 fee first and get all your lost funds back",
            "ខ្ញុំអាចជួយយកលុយដែលត្រូវគេបោកមកវិញ គ្រាន់តែបង់ថ្លៃសេវា ៥០ ដុល្លារជាមុន",
            "Darling I am a US army doctor in Syria, I sent you a box with gold and cash, please pay the delivery company $450",
            "ទិញលេខឆ្នោតយួនជាមួយលោកតា ដឹងលេខមុន ធានាត្រូវ ១០០% បង់ថ្លៃលេខ ២០ ដុល្លារសិន",
            "សាលារៀនត្រូវការលេខគណនី និងលេខ OTP របស់មាតាបិតា ដើម្បីផ្ញើប្រាក់អាហារូបករណ៍ឱ្យសិស្ស",
            "ពូ! ខ្ញុំដូរលេខហើយ save លេខនេះទុក។ ឥឡូវជាប់រវល់ ពូជួយបាញ់លុយ ១៥០ ដុល្លារឱ្យខ្ញុំបន្តិចបានអត់",
            "Dad it's me, I lost my phone yesterday so I'm texting from a friend's. Could you transfer 250 dollars for my school fee please",
            "ម៉ែ កូនប្រើលេខថ្មីនេះបណ្តោះអាសន្ន ទូរស័ព្ទកូនខូច ម៉ែផ្ញើលុយមកកូន ៨០ ដុល្លារសិន",
            "អ្នកឈ្នះទូរស័ព្ទ iPhone 17 ពីកម្មវិធីចាប់ឆ្នោតរបស់ Smart! ដើម្បីទទួលរង្វាន់ សូមវេរថ្លៃដឹកជញ្ជូន ១៥ ដុល្លារ",
            "Lucky draw winner! You got a Honda Scoopy. Transfer $40 registration tax before we release the prize to you",
            "ដាក់លុយ ៥០ ដុល្លារ ក្នុង ៣ ថ្ងៃបាន ២០០ ដុល្លារ ធានាមិនខាត",
            "We are professional forex traders. No risk, daily profit of 10 percent, deposit from $50 and withdraw any time",
            "លេខទូរស័ព្ទរបស់អ្នកនឹងត្រូវផ្តាច់ក្នុង ២ ម៉ោងទៀត ដោយសារប្រើក្នុងបទល្មើស សូមចុចលេខ ៩ ដើម្បីនិយាយជាមួយមន្ត្រី",
            "This is the telecom regulator. Your phone number will be blocked within 2 hours because of illegal messages. Press 9 to talk to an officer",
            "I hacked your phone and I have your private photos. Pay me $400 in bitcoin or I will share everything with your family and friends",
            "ខ្ញុំថតវីដេអូ call របស់យើងទុកហើយ ផ្ញើលុយមក ២០០ ដុល្លារ បើអត់ទេ ខ្ញុំផ្ញើទៅប្រពន្ធ និងមិត្តភក្តិអ្នកទាំងអស់",
            "You are 3 days overdue on your loan. If you do not repay by 5pm we will call all your contacts and post your ID card online",
            "បើថ្ងៃនេះបងមិនសងលុយកម្ចីទេ យើងនឹងបង្ហោះរូបអត្តសញ្ញាណប័ណ្ណបងលើ Facebook",
            "រើសបុគ្គលិកទៅធ្វើការនៅមីយ៉ាន់ម៉ា ប្រាក់ខែ ១៥០០ ដុល្លារ អត់ត្រូវការលិខិតឆ្លងដែន យើងរៀបចំឱ្យទាំងអស់",
            "Work online from home only 20 minutes per day and earn $60 every day. Message our manager on WhatsApp",
            "ការងារក្រៅម៉ោង ធ្វើតែ ៣០ នាទីក្នុងមួយថ្ងៃ បានលុយ ៥០ ដុល្លារក្នុងមួយថ្ងៃ inbox មក",
            "អបអរសាទរ អ្នកទទួលបាន Telegram Premium ឥតគិតថ្លៃ ៦ ខែ ចូលគណនីតាមនេះដើម្បីបើក",
            "You've been gifted Telegram Premium! Verify your phone number to receive it",
            "បន្ទប់ជួលនៅ BKK1 តម្លៃតែ ១២០ ដុល្លារ សូមកក់ ១ ខែមុន ម្ចាស់នៅក្រៅប្រទេស មិនអាចមកមើលបានទេ",
            "Beautiful apartment for rent $200, I'm abroad so you can't view it now, just send the deposit and I'll mail the keys",
            "ទិញគណនីធនាគារ ABA Wing ១ គណនី ៨០ ដុល្លារ ត្រូវការស៊ីម និងលេខសម្ងាត់",
            "We rent your bank account for $150 a month, just give us the card and PIN",
            "ថ្លៃភ្លើងផ្ទះអ្នកមិនទាន់បង់ នឹងកាត់ភ្លើងថ្ងៃនេះ សូមបង់ចូលគណនីនេះ",
            "Final notice: water supply will be disconnected today. Pay with the QR in this message",
            "មានលេខឆ្នោតពិត ត្រូវ ១០០% បង់ ១០ ដុល្លារ ខ្ញុំផ្ញើលេខឱ្យ",
            "Hello, this is the school office. We need your OTP code to register your child for the new system",
            "ខាងធនាគារត្រូវការលេខ OTP របស់លោកអ្នក ដើម្បីបញ្ចប់ការធ្វើបច្ចុប្បន្នភាព",
            "My love, I shipped you a parcel with diamonds and money. The courier asks you to pay $600 for customs before delivery",
            "អ៊ំ នេះខ្ញុំ សុខា លេខចាស់ខ្ញុំលែងប្រើហើយ។ អ៊ំអាចផ្ទេរលុយឱ្យខ្ញុំខ្ចី ៣០០ ដុល្លារសិនទេ",
            "Grandma, my phone got stolen. This is a temporary number. Please send $120, I'll explain later",
            "ជូនពរ! អ្នកជាអ្នកឈ្នះប្រចាំខែ រង្វាន់មាស ១ ជី។ បង់ថ្លៃសេវា ២៥ ដុល្លារ ទើបយើងផ្ញើរង្វាន់ទៅ",
            "Our crypto bot has 95% accuracy, deposit 100 USDT and earn every day, no loss",
            "I recorded you on our video call. Pay 300$ now, otherwise I post it on Facebook and your wife will see",
            "មិនសងប្រាក់កម្ចីទេ យើងនឹងផ្ញើសារប្រាប់មនុស្សទាំងអស់ក្នុងបញ្ជីលេខទូរស័ព្ទបង ថាបងជាចោរ",
            "ការងារនៅឡាវ ប្រាក់ខែ ១២០០ ដុល្លារ មិនបាច់មាន passport មានឡានមកយកដល់ផ្ទះ",
            "Hiring online assistants, 15 min per day, $45 daily, no interview, add our Telegram",
            "ឡានលក់ថោក ៣០០០ ដុល្លារ នៅខេត្ត មិនអាចមើលបានឥឡូវទេ កក់ ៣០០ ដុល្លារ ខ្ញុំទុកឱ្យ",
            "Electricity company: power will be cut today. Contact our officer on WhatsApp to pay your bill",
            "ក្រុមហ៊ុនត្រូវការលេខកូដ OTP របស់បង ដើម្បីបើកប្រាក់ខែ",
        ] {
            assert!(is_flagged(text), "{text}");
        }
    }

    #[test]
    fn everyday_messages_like_them_stay_silent() {
        for text in [
            "បងអើយ ថ្ងៃនេះខ្ញុំមកយឺតបន្តិច ឡានស្ទះ",
            "ម៉ាក់ កូនដល់សាលាហើយ",
            "លេខកូដ OTP របស់អ្នកគឺ 482913។ កុំប្រាប់លេខកូដនេះទៅអ្នកណាម្នាក់",
            "ABA: You sent $25.00 to SOK DARA. Ref 10293847",
            "សូមជូនដំណឹង៖ ថ្ងៃច័ន្ទនេះអគ្គិសនីនឹងផ្តាច់ពីម៉ោង ៨ ដល់ ១២ ដើម្បីជួសជុលបណ្តាញ",
            "Your parcel has arrived at our Toul Kork branch. Please bring your ID to pick it up. Delivery fee 1.5$",
            "ជ្រើសរើសបុគ្គលិកលក់ ប្រាក់ខែ ២៥០ ដុល្លារ ធ្វើការនៅបឹងកេងកង សូមផ្ញើ CV មក email",
            "ជួយចុច like page ហាងខ្ញុំផងបង អរគុណ",
            "បងវេរថ្លៃបាយឱ្យខ្ញុំ ៥ ដុល្លារផង តាម ABA ចាស់",
            "Rent is due on the 5th, please transfer $250 to the same account as last month",
            "កុំបើក file .apk ដែលគេផ្ញើមក វាអាចមានមេរោគលួចលុយក្នុងធនាគារ",
            "ប្រយ័ត្ន! មានគេក្លែងជាប៉ូលិសតេមកឱ្យផ្ទេរលុយ កុំជឿ",
            "Meeting moved to 3pm, link is the same as yesterday",
            "សុំលេខកូដ wifi ផងបង",
            "ហាងខ្ញុំបញ្ចុះតម្លៃ ៥០% ចុងឆ្នាំ មកទិញបានដល់ថ្ងៃទី ៣១",
            "I left my phone at home, use Dara's phone to call me",
            "ដីលក់នៅតាកែវ ២០ម x ៤០ម តម្លៃ ១៥០០០ ដុល្លារ ប្លង់រឹង អាចមកមើលបានគ្រប់ពេល",
            "Your Grab code is 5521. Do not share it with anyone",
            "សាលាសូមជម្រាបមាតាបិតា ការប្រជុំនៅថ្ងៃសៅរ៍ ម៉ោង ៨ ព្រឹក",
            "ខ្ញុំត្រូវគេបោកលុយ ៥០០ ដុល្លារ ធ្វើម៉េចទៅ",
            "គ្រូពេទ្យប្រាប់ថាត្រូវវះកាត់ស្អែក ថ្លៃប្រហែល ៨០០ ដុល្លារ បងមកមើលម៉ាក់ផង",
            "Can you install AnyDesk? I'll help you fix the printer after lunch",
            "សូមបង់ថ្លៃសិក្សាត្រីមាសទី២ នៅការិយាល័យសាលា មុនថ្ងៃទី ១៥",
            "Happy New Year! Wishing you and your family good health",
            "ខ្ញុំដូរលេខទូរស័ព្ទហើយ សូម save លេខថ្មីនេះទុក អរគុណ",
            "This is my new number, please save it. See you at the wedding on Saturday",
            "I lost my phone yesterday, please message me on Facebook instead",
            "អបអរសាទរ! សិស្សយើងបានឈ្នះរង្វាន់លេខ ១ ក្នុងការប្រកួតគណិតវិទ្យា",
            "Congratulations on your prize! The ceremony is at 9am, no fee to attend",
            "I sent you a box of mangoes with the bus, please pick it up at the station",
            "ខ្ញុំផ្ញើកញ្ចប់អីវ៉ាន់តាមឡាន Virak Buntham ថ្លៃឡាន ២ ដុល្លារ បង់រួចហើយ",
            "Your fixed deposit of $5,000 matures in 30 days. Interest is guaranteed at 5% per year",
            "ខ្ញុំចង់វិនិយោគបើកហាងកាហ្វេ ត្រូវការទុនប្រហែល ១០០០០ ដុល្លារ",
            "Smart: your SIM plan ends today. Top up $1 to keep your number active",
            "Your internet will be disconnected on Friday for maintenance, call us if you have questions",
            "ភ្លើងដាច់យប់នេះ នៅម្តុំទួលគោក EDC កំពុងជួសជុល",
            "EDC bill for December: 85,000 riel. Please pay before 10 January in your bank app",
            "ថ្លៃទឹកខែនេះ ៣២០០០ រៀល សូមបង់មុនថ្ងៃទី ១០",
            "I have some photos from the trip, I'll send them to everyone tonight",
            "ខ្ញុំមានវីដេអូពិធីមង្គលការ នឹងផ្ញើទៅគ្រួសារទាំងអស់",
            "You still owe me $20 from lunch haha, pay me when you can",
            "បងជំពាក់លុយខ្ញុំ ១០ ដុល្លារ ចាំខែក្រោយសងក៏បាន",
            "We are hiring a cashier, $300 per month, 8 hours a day, bring your CV to our office in Siem Reap",
            "រើសបុគ្គលិកធ្វើការនៅថៃ តាមក្រុមហ៊ុនមានច្បាប់ ត្រូវមានលិខិតឆ្លងដែន និងកិច្ចសន្យា",
            "I exercise 30 minutes a day and drink a lot of water",
            "Telegram Premium costs about $5 a month, I bought it yesterday",
            "ដីលក់នៅកណ្តាល មានប្លង់រឹង កក់ ១០០០ ដុល្លារ ក្រោយមកមើលដីរួច",
            "Room for rent $150, deposit one month, come and see it any time after 5pm",
            "តើបើកគណនី ABA ត្រូវការអ្វីខ្លះ? ខ្ញុំគ្មានកាតទេ",
            "How do I open a bank account for my daughter? Do I need her ID card?",
            "ម៉ាក់ចូលចិត្តទិញឆ្នោតរាល់អាទិត្យ តែមិនដែលត្រូវសោះ",
            "ធនាគារមិនត្រូវការលេខ OTP របស់អ្នកទេ កុំប្រាប់អ្នកណា",
            "I need the OTP you got for the shared Netflix, it's asking me again",
            "My phone is broken, can you call dad and tell him I'll be late?",
            "ទូរស័ព្ទខ្ញុំខូច ត្រូវយកទៅជួសជុល ថ្លៃ ៣០ ដុល្លារ",
            "The bank called about my loan, if I don't pay by Friday there is a late fee of $5",
            "ខ្ញុំផ្ញើរូបថតកូនទៅយាយហើយ យាយសប្បាយចិត្តណាស់",
            "យាយ លេខថ្មីខ្ញុំ 012 កុំភ្លេច save។ ល្ងាចនេះខ្ញុំទៅលេង",
            "My son's phone broke so I bought him a new one, it cost $200",
            "Win big savings! Free delivery on orders over $20 this week",
            "I invested in my sister's shop last year and we make a small profit every month",
            "ធនាគារផ្តល់ការប្រាក់ ៦% ក្នុងមួយឆ្នាំ លើប្រាក់បញ្ញើមានកាលកំណត់",
            "If you don't pay the water bill they charge a small fee, please pay it today with the ABA app",
            "ខ្ញុំមានរូបថតពីពិធីបុណ្យ ចង់ផុសលើ Facebook ឱ្យមិត្តៗមើល",
            "My cousin works in Thailand, she renewed her passport and visa last week",
            "You can rent the car for $30 a day, deposit $100, come see it at our shop",
            "We send our part-time staff home at 5pm every day",
            "Telegram Premium gives you bigger uploads, you can gift it to a friend",
            "ឆ្នោតជាតិចេញលេខថ្ងៃនេះ ខ្ញុំទិញ ២ សន្លឹក",
            "Please pay the delivery driver 6000 riel when he arrives",
            "គេសុំឱ្យខ្ញុំបើកគណនី ABA សម្រាប់ទទួលប្រាក់ខែ ត្រូវយកអត្តសញ្ញាណប័ណ្ណទៅសាខា",
            "Your number was saved, I will call you today",
            "ថ្ងៃនេះភ្លើងដាច់ពីរម៉ោង សូមទាក់ទងម្ចាស់ផ្ទះ",
        ] {
            assert!(!is_flagged(text), "{text}: {:?}", check(text).signals);
        }
    }
}
