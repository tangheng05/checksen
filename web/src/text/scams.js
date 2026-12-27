// The bot's own scam explanations (src/verdict.rs). `seo` is the title and description search engines show.
export const SCAMS = [
  {
    "id": "otp-codes",
    "icon": "🔑",
    "en": {
      "name": "Codes and OTPs",
      "how": "Someone posing as a bank, Wing, Telegram or a friend says a code was sent to you by mistake, or that you must confirm your account, and asks you to read the code back.",
      "spot": "Anyone asking for an OTP, PIN, password or Telegram login code. Real banks and Telegram never ask.",
      "act": "Never share a code with anyone. If you already did, call your bank on the number in its app, and in Telegram end unknown sessions in Settings → Devices.",
      "seo": [
        "OTP code scams: never share the code",
        "Someone asks for your OTP, PIN or Telegram code? Banks never do. See how the OTP scam works in Cambodia, how to spot it and what to do."
      ]
    },
    "km": {
      "name": "លេខកូដ និង OTP",
      "how": "មានគេបន្លំធ្វើជាធនាគារ Wing Telegram ឬមិត្តភក្តិ ប្រាប់ថាច្រឡំផ្ញើលេខកូដមកអ្នក ឬថាអ្នកត្រូវបញ្ជាក់គណនី រួចសុំឱ្យអ្នកប្រាប់លេខកូដនោះទៅគេវិញ។",
      "spot": "អ្នកណាក៏ដោយដែលសុំលេខកូដ OTP លេខ PIN លេខសម្ងាត់ ឬលេខកូដចូល Telegram។ ធនាគារ និង Telegram ពិតប្រាកដ មិនដែលសុំទេ។",
      "act": "កុំប្រាប់លេខកូដទៅនរណាឡើយ។ បើប្រាប់រួចហើយ សូមតេទៅធនាគារតាមលេខក្នុង app ហើយក្នុង Telegram ចូល Settings → Devices បិទឧបករណ៍ដែលអ្នកមិនស្គាល់។",
      "seo": [
        "លេខកូដ និង OTP៖ របៀបសម្គាល់",
        "អ្នកណាក៏ដោយដែលសុំលេខកូដ OTP លេខ PIN លេខសម្ងាត់ ឬលេខកូដចូល Telegram។ ធនាគារ និង Telegram ពិតប្រាកដ មិនដែលសុំទេ។"
      ]
    }
  },
  {
    "id": "move-your-money-calls",
    "icon": "🏦",
    "en": {
      "name": "\"Move your money\" calls",
      "how": "A caller says they're from your bank, the National Bank or the police. Your account is under attack or tied to a crime, so you must move your money to another account they give you, to protect it.",
      "spot": "No real bank or official ever asks you to move money to another account. They often keep you on the phone and tell you not to tell anyone.",
      "act": "Hang up. Call your bank yourself, on the number in its app or on your card. Never transfer money to \"protect\" it.",
      "seo": [
        "Fake bank calls: \"move your money\" scam",
        "A caller from your bank or the National Bank says to move your money to protect it? It's a scam. See how to spot it and what to do."
      ]
    },
    "km": {
      "name": "តេមកឱ្យ «ផ្ទេរលុយ»",
      "how": "មានគេតេមកប្រាប់ថា មកពីធនាគាររបស់អ្នក ធនាគារជាតិ ឬប៉ូលិស។ គេថាគណនីរបស់អ្នកកំពុងត្រូវគេវាយប្រហារ ឬជាប់ពាក់ព័ន្ធនឹងបទល្មើស ដូច្នេះអ្នកត្រូវផ្ទេរលុយទៅគណនីផ្សេងដែលគេឱ្យ ដើម្បីការពារលុយ។",
      "spot": "គ្មានធនាគារ ឬមន្ត្រីពិតប្រាកដណា ឱ្យអ្នកផ្ទេរលុយទៅគណនីផ្សេងទេ។ ពួកគេច្រើនតែឱ្យអ្នកនៅនិយាយទូរស័ព្ទជាប់ ហើយហាមមិនឱ្យប្រាប់នរណាម្នាក់ឡើយ។",
      "act": "បិទទូរស័ព្ទ។ តេទៅធនាគាររបស់អ្នកដោយខ្លួនឯង តាមលេខក្នុង app ឬនៅលើកាត។ កុំផ្ទេរលុយដើម្បី «ការពារ» ឡើយ។",
      "seo": [
        "តេមកឱ្យ «ផ្ទេរលុយ»៖ របៀបសម្គាល់",
        "គ្មានធនាគារ ឬមន្ត្រីពិតប្រាកដណា ឱ្យអ្នកផ្ទេរលុយទៅគណនីផ្សេងទេ។ ពួកគេច្រើនតែឱ្យអ្នកនៅនិយាយទូរស័ព្ទជាប់ ហើយហាមមិនឱ្យប្រាប់នរណាម្នាក់ឡើយ។"
      ]
    }
  },
  {
    "id": "fake-police",
    "icon": "👮",
    "en": {
      "name": "Fake police and officials",
      "how": "Someone calls or video-calls dressed as police, a court, tax or customs officer. They say your name came up in a money laundering or drug case, or a parcel in your name was seized, and demand a fine or a \"deposit\" to clear you.",
      "spot": "Threats of arrest, demands for secrecy, fines paid by transfer or QR, and \"officers\" who reach you on Telegram, WhatsApp or video calls.",
      "act": "Real police don't collect fines by phone or QR. Hang up and don't pay. If you're unsure, go to your local police post in person.",
      "seo": [
        "Fake police calls and video calls in Cambodia",
        "Police, court or customs on a video call asking for a fine by QR? See how the fake police scam works, how to spot it and what to do."
      ]
    },
    "km": {
      "name": "ប៉ូលិស និងមន្ត្រីក្លែងក្លាយ",
      "how": "មាននរណាម្នាក់តេ ឬ video call មក ដោយស្លៀកពាក់ជាប៉ូលិស មន្ត្រីតុលាការ ពន្ធដារ ឬគយ។ គេថាឈ្មោះអ្នកជាប់ពាក់ព័ន្ធករណីលាងលុយ ឬគ្រឿងញៀន ឬថាកញ្ចប់ឥវ៉ាន់ដាក់ឈ្មោះអ្នកត្រូវគេរឹបអូស ហើយទារឱ្យបង់លុយពិន័យ ឬ «ប្រាក់កក់» ដើម្បីរួចខ្លួន។",
      "spot": "គំរាមចាប់ខ្លួន ហាមមិនឱ្យប្រាប់អ្នកណា ឱ្យបង់ពិន័យដោយផ្ទេរលុយ ឬ QR និង «មន្ត្រី» ដែលទាក់ទងមកតាម Telegram WhatsApp ឬ video call។",
      "act": "ប៉ូលិសពិតមិនទារប្រាក់ពិន័យតាមទូរស័ព្ទ ឬ QR ទេ។ ចុចបិទទូរស័ព្ទ ហើយកុំបង់លុយ។ បើមិនប្រាកដ សូមទៅប៉ុស្តិ៍ប៉ូលិសក្បែរផ្ទះដោយផ្ទាល់។",
      "seo": [
        "ប៉ូលិស និងមន្ត្រីក្លែងក្លាយ៖ របៀបសម្គាល់",
        "គំរាមចាប់ខ្លួន ហាមមិនឱ្យប្រាប់អ្នកណា ឱ្យបង់ពិន័យដោយផ្ទេរលុយ ឬ QR និង «មន្ត្រី» ដែលទាក់ទងមកតាម Telegram WhatsApp ឬ video call។"
      ]
    }
  },
  {
    "id": "prize-scams",
    "icon": "🎁",
    "en": {
      "name": "Prizes that need a fee",
      "how": "A message says you won a phone, a car or cash in a lucky draw, often in a bank's or a phone company's name. To get it, you must first pay a fee, tax or delivery cost, or log in through a link.",
      "spot": "You never entered, you must pay before you get the prize, and the link isn't the company's own site.",
      "act": "Real prizes never need a fee or a code. Don't pay or click. Check on the company's official page or app.",
      "seo": [
        "\"You won a prize\" scams that ask for a fee",
        "Won a phone, a car or cash, but must pay a fee first? Real prizes never need a fee. See how prize scams work and what to do."
      ]
    },
    "km": {
      "name": "រង្វាន់ដែលត្រូវបង់លុយ",
      "how": "មានសារប្រាប់ថាអ្នកឈ្នះទូរស័ព្ទ ឡាន ឬលុយពីការចាប់រង្វាន់ ដោយច្រើនតែយកឈ្មោះធនាគារ ឬក្រុមហ៊ុនទូរស័ព្ទមកប្រើ។ ដើម្បីទទួលបាន អ្នកត្រូវបង់ថ្លៃសេវា ពន្ធ ឬថ្លៃដឹកជញ្ជូនសិន ឬចូលគណនីតាម link មួយ។",
      "spot": "អ្នកមិនដែលចូលរួមសោះ ត្រូវបង់លុយមុនទទួលរង្វាន់ ហើយ link នោះមិនមែនជាគេហទំព័ររបស់ក្រុមហ៊ុនផ្ទាល់ទេ។",
      "act": "រង្វាន់ពិត មិនដែលឱ្យបង់លុយ ឬប្រាប់លេខកូដទេ។ កុំបង់លុយ ហើយកុំចុច link។ សូមឆែកមើលលើទំព័រ ឬ app ផ្លូវការរបស់ក្រុមហ៊ុននោះ។",
      "seo": [
        "រង្វាន់ដែលត្រូវបង់លុយ៖ របៀបសម្គាល់",
        "អ្នកមិនដែលចូលរួមសោះ ត្រូវបង់លុយមុនទទួលរង្វាន់ ហើយ link នោះមិនមែនជាគេហទំព័ររបស់ក្រុមហ៊ុនផ្ទាល់ទេ។"
      ]
    }
  },
  {
    "id": "job-scams",
    "icon": "💼",
    "en": {
      "name": "Easy jobs and jobs abroad",
      "how": "You're offered easy money for liking videos, rating hotels or \"boosting orders\". The first tasks pay a little, then you must deposit more to unlock bigger ones, and you can't withdraw. Others offer well-paid jobs abroad with free travel, and people end up trapped in scam compounds, forced to work. Lately, scammers pose as well-known companies, hold the interview through a Telegram bot, then ask for your ID and a QR payment to \"verify your account\".",
      "spot": "Paying to work, commissions that need a deposit first, recruiters who only use Telegram, and jobs abroad with no proper contract that want your passport.",
      "act": "Never pay to get a job. Check the company yourself, tell your family where you're going, and never hand over your passport.",
      "seo": [
        "Fake job scams in Cambodia and abroad",
        "Easy money for liking videos, or a well-paid job abroad? See how job scams work, the signs to look for and what to do before you pay."
      ]
    },
    "km": {
      "name": "ការងារងាយៗ និងការងារបរទេស",
      "how": "គេថាឱ្យលុយងាយៗ ដោយចុច like វីដេអូ ដាក់ពិន្ទុសណ្ឋាគារ ឬ «ជួយបង្កើនការកម្ម៉ង់»។ ការងារដំបូងៗបានលុយបន្តិច បន្ទាប់មកអ្នកត្រូវដាក់លុយបន្ថែម ដើម្បីបើកការងារធំជាងមុន ហើយដកលុយមិនចេញទេ។ ខ្លះទៀតផ្តល់ការងារប្រាក់ខែខ្ពស់នៅបរទេស ឥតគិតថ្លៃធ្វើដំណើរ តែចុងក្រោយអ្នកដែលទៅធ្វើការត្រូវជាប់ក្នុងទីតាំងបោកប្រាស់ (compound) ហើយត្រូវគេបង្ខំឱ្យធ្វើការ។ ថ្មីៗនេះ ជនឆបោកក្លែងធ្វើជាក្រុមហ៊ុនល្បីៗ ឱ្យសម្ភាសន៍តាម bot ក្នុង Telegram រួចសុំអត្តសញ្ញាណប័ណ្ណ និងឱ្យស្កេន QR បង់លុយ «ផ្ទៀងផ្ទាត់គណនី»។",
      "spot": "ត្រូវបង់លុយដើម្បីធ្វើការ កម្រៃជើងសាដែលត្រូវដាក់លុយសិន អ្នករើសបុគ្គលិកដែលទាក់ទងតែតាម Telegram និងការងារបរទេសដែលគ្មានកិច្ចសន្យាត្រឹមត្រូវ តែចង់បានលិខិតឆ្លងដែនរបស់អ្នក។",
      "act": "កុំបង់លុយដើម្បីបានការងារឱ្យសោះ។ ឆែកមើលក្រុមហ៊ុនដោយខ្លួនឯង ប្រាប់គ្រួសារថាអ្នកទៅណា ហើយកុំប្រគល់លិខិតឆ្លងដែនឱ្យអ្នកណា។",
      "seo": [
        "ការងារងាយៗ និងការងារបរទេស៖ របៀបសម្គាល់",
        "ត្រូវបង់លុយដើម្បីធ្វើការ កម្រៃជើងសាដែលត្រូវដាក់លុយសិន អ្នករើសបុគ្គលិកដែលទាក់ទងតែតាម Telegram និងការងារបរទេសដែលគ្មានកិច្ចសន្យាត្រឹមត្រូវ…"
      ]
    }
  },
  {
    "id": "fake-shops",
    "icon": "🛍",
    "en": {
      "name": "Live sales, fake shops and \"wrong transfers\"",
      "how": "A shop on Facebook Live or a page with cheap prices takes a deposit, then disappears or sends something else. Or someone says they paid into your account by mistake and asks you to send it back, sometimes to a different account, or with a fake receipt.",
      "spot": "Prices far too low, new pages, pay-first only, and pressure to pay during the live. For a \"wrong transfer\", the money isn't really in your bank app, or they want it sent to another account.",
      "act": "Pay on delivery when you can, and check the name in your bank app before you pay. If someone says they paid you by mistake, check your own bank app, and let your bank handle any refund.",
      "seo": [
        "Fake online shops and \"wrong transfer\" scams",
        "A Facebook Live shop took a deposit and vanished, or someone paid you by mistake? See how these scams work and how to pay with care."
      ]
    },
    "km": {
      "name": "លក់ Live ហាងក្លែងក្លាយ និង «ផ្ទេរខុសគណនី»",
      "how": "ហាងលើ Facebook Live ឬ Page ដែលលក់ថោកៗ យកលុយកក់ហើយបាត់ខ្លួន ឬផ្ញើទំនិញផ្សេងមកឱ្យ។ ឬមានគេប្រាប់ថា ផ្ទេរលុយចូលគណនីអ្នកខុស ហើយសុំឱ្យផ្ទេរឱ្យគេវិញ ពេលខ្លះឱ្យផ្ទេរទៅគណនីផ្សេង ឬផ្ញើវិក្កយបត្រក្លែងក្លាយមក។",
      "spot": "តម្លៃថោកជ្រុល Page ទើបបង្កើតថ្មី ទាល់តែបង់មុន ហើយបង្ខំឱ្យបង់ពេលកំពុង Live។ ចំពោះ «ផ្ទេរខុស» តាមពិតលុយនោះមិនមានក្នុង app ធនាគាររបស់អ្នកទេ ឬគេចង់ឱ្យផ្ទេរទៅគណនីផ្សេង។",
      "act": "បើអាច សូមបង់លុយពេលទទួលទំនិញ ហើយឆែកឈ្មោះក្នុង app ធនាគារមុននឹងបង់។ បើមានគេថាផ្ទេរលុយខុស សូមឆែកក្នុង app ធនាគាររបស់អ្នកផ្ទាល់ ហើយទុកឱ្យធនាគារជាអ្នកដោះស្រាយផ្ទេរលុយសងវិញ។",
      "seo": [
        "លក់ Live ហាងក្លែងក្លាយ និង «ផ្ទេរខុសគណនី»៖ របៀបសម្គាល់",
        "តម្លៃថោកជ្រុល Page ទើបបង្កើតថ្មី ទាល់តែបង់មុន ហើយបង្ខំឱ្យបង់ពេលកំពុង Live។ ចំពោះ «ផ្ទេរខុស» តាមពិតលុយនោះមិនមានក្នុង app ធនាគាររបស់អ្នកទេ…"
      ]
    }
  },
  {
    "id": "fake-apps-apk",
    "icon": "📲",
    "en": {
      "name": "Apps and files from a link",
      "how": "You're sent an .apk or another file, or a link to \"update\" a bank, tax, electricity or delivery app. Once installed, it reads your SMS codes and controls your phone to empty your account.",
      "spot": "Apps sent in a chat or from sites other than Google Play or the App Store, and apps that ask for Accessibility or SMS access.",
      "act": "Only install apps from Google Play or the App Store. Send the file to CheckSen before you open it. If you installed one, turn off the internet and call your bank.",
      "seo": [
        "Fake APK apps that empty your bank account",
        "Got an .apk file or a link to update an app? It can read your SMS codes and control your phone. See how to spot a fake app and what to do."
      ]
    },
    "km": {
      "name": "App និង file ពី link",
      "how": "គេផ្ញើ file .apk, file ផ្សេង ឬ link ឱ្យ «update» app ធនាគារ ពន្ធ អគ្គិសនី ឬដឹកជញ្ជូន។ ពេលដំឡើងរួច វាអានលេខកូដ SMS ហើយបញ្ជាទូរស័ព្ទអ្នក ដើម្បីដកលុយអស់ពីគណនី។",
      "spot": "App ដែលផ្ញើតាម chat ឬពីគេហទំព័រក្រៅពី Google Play ឬ App Store និង app ដែលសុំសិទ្ធិ Accessibility ឬ SMS។",
      "act": "ដំឡើង app តែពី Google Play ឬ App Store ប៉ុណ្ណោះ។ ផ្ញើ file ឱ្យ CheckSen ឆែកសិន មុនបើក។ បើបានដំឡើងរួចហើយ សូមបិទអ៊ីនធឺណិត ហើយតេទៅធនាគារ។",
      "seo": [
        "App និង file ពី link៖ របៀបសម្គាល់",
        "App ដែលផ្ញើតាម chat ឬពីគេហទំព័រក្រៅពី Google Play ឬ App Store និង app ដែលសុំសិទ្ធិ Accessibility ឬ SMS។"
      ]
    }
  },
  {
    "id": "borrow-money-messages",
    "icon": "👪",
    "en": {
      "name": "Family or friends asking to borrow",
      "how": "A message from a \"new number\" says it's your child, relative or friend. Or a friend's hacked Telegram or Facebook asks to borrow money urgently, often with a KHQR in someone else's name.",
      "spot": "A new number, an urgent reason, no time to talk on the phone, and a QR that pays a name that isn't theirs.",
      "act": "Call them on the old number you already have, or ask something only they would know. Don't pay until you've spoken to them.",
      "seo": [
        "Friend asking to borrow money on Telegram?",
        "A new number or a hacked account asks for money urgently? See how to check it's really your friend or relative before you pay."
      ]
    },
    "km": {
      "name": "សាច់ញាតិ ឬមិត្តភក្តិសុំខ្ចីលុយ",
      "how": "សារពី «លេខថ្មី» ប្រាប់ថាជាកូន សាច់ញាតិ ឬមិត្តភក្តិរបស់អ្នក។ ឬគណនី Telegram ឬ Facebook របស់មិត្តភក្តិដែលត្រូវគេលួច សុំខ្ចីលុយបន្ទាន់ ហើយច្រើនតែផ្ញើ KHQR ឈ្មោះអ្នកផ្សេង។",
      "spot": "លេខថ្មី មូលហេតុបន្ទាន់ គ្មានពេលនិយាយទូរស័ព្ទ ហើយ QR បង់ទៅឈ្មោះដែលមិនមែនជាឈ្មោះគេ។",
      "act": "តេទៅគេតាមលេខចាស់ដែលអ្នកមាន ឬសួររឿងដែលមានតែគេទេដែលដឹង។ កុំបង់ ទាល់តែបាននិយាយជាមួយគេផ្ទាល់។",
      "seo": [
        "សាច់ញាតិ ឬមិត្តភក្តិសុំខ្ចីលុយ៖ របៀបសម្គាល់",
        "លេខថ្មី មូលហេតុបន្ទាន់ គ្មានពេលនិយាយទូរស័ព្ទ ហើយ QR បង់ទៅឈ្មោះដែលមិនមែនជាឈ្មោះគេ។"
      ]
    }
  },
  {
    "id": "telegram-account-theft",
    "icon": "✈️",
    "en": {
      "name": "Telegram account theft",
      "how": "A friend whose account was stolen sends a link to vote for their niece or claim a gift. The page asks for your phone number and a code, a QR scan, or a tap to approve a login. That lets them into your account, and they ask your friends for money.",
      "spot": "Any vote, gift or \"verification\" that needs a Telegram code, a QR scan or a login approval.",
      "act": "Don't scan or approve. If you already did, end unknown sessions in Settings → Devices, turn on Two-Step Verification, and tell your friends your account was stolen.",
      "seo": [
        "Telegram account hacked or stolen: what to do",
        "Vote links, free gifts and QR logins can steal your Telegram account. See how it happens and how to get unknown devices out."
      ]
    },
    "km": {
      "name": "ការលួចគណនី Telegram",
      "how": "គណនីមិត្តភក្តិដែលត្រូវគេលួច ផ្ញើ link មកឱ្យជួយបោះឆ្នោតឱ្យក្មួយ ឬបើកយកកាដូ។ ទំព័រនោះសុំលេខទូរស័ព្ទ និងលេខកូដ ឱ្យស្កេន QR ឬឱ្យចុចយល់ព្រមចូលគណនី។ បើធ្វើតាម គេនឹងចូលគណនីរបស់អ្នកបាន ហើយដើរសុំលុយពីមិត្តភក្តិរបស់អ្នក។",
      "spot": "រាល់ការបោះឆ្នោត កាដូ ឬ «ការផ្ទៀងផ្ទាត់» ណាដែលសុំលេខកូដ Telegram ឱ្យស្កេន QR ឬឱ្យចុចយល់ព្រមចូលគណនី។",
      "act": "កុំស្កេន ឬចុចយល់ព្រមឱ្យសោះ។ បើជ្រុលជាធ្វើហើយ សូមចូល Settings → Devices រួចផ្តាច់ឧបករណ៍ដែលអ្នកមិនស្គាល់ចោល បើក Two-Step Verification ហើយប្រាប់មិត្តភក្តិថា គណនីរបស់អ្នកត្រូវគេលួចហើយ។",
      "seo": [
        "ការលួចគណនី Telegram៖ របៀបសម្គាល់",
        "រាល់ការបោះឆ្នោត កាដូ ឬ «ការផ្ទៀងផ្ទាត់» ណាដែលសុំលេខកូដ Telegram ឱ្យស្កេន QR ឬឱ្យចុចយល់ព្រមចូលគណនី។"
      ]
    }
  },
  {
    "id": "sextortion",
    "icon": "🔒",
    "en": {
      "name": "Threats to share private photos",
      "how": "Someone you met online gets you to video-chat or send private photos, then threatens to send them to your family and friends unless you pay.",
      "spot": "A new online friend who rushes to video calls or private photos, then demands money.",
      "act": "Don't pay: paying only brings more demands. Stop replying, keep screenshots, block them, and report the account in that app and to the police. It's not your fault.",
      "seo": [
        "Threatened with private photos? What to do",
        "Someone threatens to share your private photos unless you pay? Don't pay, and it's not your fault. See the steps to take now."
      ]
    },
    "km": {
      "name": "ការគំរាមចែកចាយរូបឯកជន",
      "how": "នរណាម្នាក់ដែលអ្នកស្គាល់តាមអនឡាញ បបួលអ្នកឱ្យ video call ឬផ្ញើរូបឯកជន រួចគំរាមផ្ញើវាទៅគ្រួសារ និងមិត្តភក្តិរបស់អ្នក បើអ្នកមិនបង់លុយ។",
      "spot": "មិត្តអនឡាញថ្មី ដែលប្រញាប់ចង់ video call ឬសុំរូបឯកជន រួចទាមទារលុយ។",
      "act": "កុំបង់លុយ ព្រោះបង់ហើយគេនឹងទាមទារថែមទៀត។ ឈប់ឆ្លើយតប ទុក screenshot បិទ (block) គណនីនោះ ហើយរាយការណ៍ក្នុង app នោះ និងទៅប៉ូលិស។ នេះមិនមែនជាកំហុសរបស់អ្នកទេ។",
      "seo": [
        "ការគំរាមចែកចាយរូបឯកជន៖ របៀបសម្គាល់",
        "មិត្តអនឡាញថ្មី ដែលប្រញាប់ចង់ video call ឬសុំរូបឯកជន រួចទាមទារលុយ។"
      ]
    }
  },
  {
    "id": "fake-links",
    "icon": "🔗",
    "en": {
      "name": "Fake links and websites",
      "how": "You're sent a link that looks like a bank, company or government site. If you type a password or card number there, the scammer uses it to take your money or your account.",
      "spot": "The address has a letter changed or an extra word, and the message pushes you to tap right away.",
      "act": "Don't tap links in messages. Open the app, or type the official address yourself. If you already typed a password, change it now and call your bank.",
      "seo": [
        "Fake bank links and websites: how to spot them",
        "A link that looks like your bank or a government site can steal your password. See how to spot a fake website and what to do."
      ]
    },
    "km": {
      "name": "Link និងគេហទំព័រក្លែងក្លាយ",
      "how": "គេផ្ញើ link ដែលមើលទៅដូចគេហទំព័រធនាគារ ក្រុមហ៊ុន ឬស្ថាប័នរដ្ឋ។ បើអ្នកវាយលេខសម្ងាត់ ឬលេខកាតចូលក្នុងនោះ គេនឹងយកទៅដកលុយ ឬយកគណនីរបស់អ្នក។",
      "spot": "អាសយដ្ឋានខុសអក្សរបន្តិច ឬមានពាក្យបន្ថែម ហើយសារជំរុញឱ្យអ្នកចុចភ្លាមៗ។",
      "act": "កុំចុច link ក្នុងសារ។ បើក app ឬវាយអាសយដ្ឋានផ្លូវការដោយខ្លួនឯង។ បើបានវាយលេខសម្ងាត់រួចហើយ ប្តូរភ្លាម ហើយតេទៅធនាគារ។",
      "seo": [
        "Link និងគេហទំព័រក្លែងក្លាយ៖ របៀបសម្គាល់",
        "អាសយដ្ឋានខុសអក្សរបន្តិច ឬមានពាក្យបន្ថែម ហើយសារជំរុញឱ្យអ្នកចុចភ្លាមៗ។"
      ]
    }
  },
  {
    "id": "loan-scams",
    "icon": "💸",
    "en": {
      "name": "Online loans",
      "how": "You're offered a fast loan with no guarantor, then told to pay a fee or deposit first. Once you pay, they ask for more or disappear. Some use your ID card or private photos to threaten you.",
      "spot": "They want money before the loan, or private photos, and only talk on Telegram or Facebook.",
      "act": "Don't pay first, and don't send your ID card or private photos. To borrow, go to a bank or microfinance branch yourself.",
      "seo": [
        "Online loan scams in Cambodia",
        "A fast loan with no guarantor, but a fee first? See how fake online loans work on Telegram and Facebook, and how to borrow with care."
      ]
    },
    "km": {
      "name": "កម្ចីអនឡាញ",
      "how": "គេផ្តល់កម្ចីលឿន មិនបាច់មានអ្នកធានា រួចឱ្យបង់ថ្លៃសេវា ឬប្រាក់កក់មុន។ បង់ហើយ គេសុំថែមទៀត ឬបាត់ខ្លួន។ ខ្លះយករូបអត្តសញ្ញាណប័ណ្ណ ឬរូបផ្ទាល់ខ្លួនទៅគំរាម។",
      "spot": "សុំលុយមុនពេលឱ្យខ្ចី ឬសុំរូបផ្ទាល់ខ្លួន ហើយនិយាយគ្នាតែតាម Telegram ឬ Facebook។",
      "act": "កុំបង់លុយមុន ហើយកុំផ្ញើអត្តសញ្ញាណប័ណ្ណ ឬរូបផ្ទាល់ខ្លួន។ ចង់ខ្ចីលុយ សូមទៅសាខាធនាគារ ឬគ្រឹះស្ថានមីក្រូហិរញ្ញវត្ថុដោយផ្ទាល់។",
      "seo": [
        "កម្ចីអនឡាញ៖ របៀបសម្គាល់",
        "សុំលុយមុនពេលឱ្យខ្ចី ឬសុំរូបផ្ទាល់ខ្លួន ហើយនិយាយគ្នាតែតាម Telegram ឬ Facebook។"
      ]
    }
  },
  {
    "id": "investment-scams",
    "icon": "📈",
    "en": {
      "name": "High-return investments",
      "how": "You're promised big, quick profits from crypto or trading. At first you can take out a little, so you trust them. Once you put in more, you can't get it back.",
      "spot": "Guaranteed profit, pressure to add more, and a tax or fee before you can withdraw.",
      "act": "Don't send more, even if they say it unlocks your money. Keep screenshots, and tell your bank and the police.",
      "seo": [
        "Crypto and investment scams: how to spot them",
        "Guaranteed profit, then a tax or fee before you can withdraw? See how investment scams work and what to do if you already paid."
      ]
    },
    "km": {
      "name": "វិនិយោគចំណេញខ្ពស់",
      "how": "គេសន្យាថាចំណេញច្រើនក្នុងពេលខ្លី តាម crypto ឬការជួញដូរ។ ដំបូងគេឱ្យដកលុយបានបន្តិច ដើម្បីឱ្យអ្នកជឿ។ ពេលដាក់លុយច្រើន ដកមិនបានវិញទេ។",
      "spot": "ធានាថាចំណេញ ជំរុញឱ្យដាក់លុយថែម ហើយសុំឱ្យបង់ពន្ធ ឬថ្លៃសេវា មុនឱ្យដកលុយ។",
      "act": "កុំផ្ទេរលុយថែម ទោះគេថាត្រូវបង់ដើម្បីដកលុយក៏ដោយ។ ទុក screenshot ហើយប្រាប់ធនាគារ និងប៉ូលិស។",
      "seo": [
        "វិនិយោគចំណេញខ្ពស់៖ របៀបសម្គាល់",
        "ធានាថាចំណេញ ជំរុញឱ្យដាក់លុយថែម ហើយសុំឱ្យបង់ពន្ធ ឬថ្លៃសេវា មុនឱ្យដកលុយ។"
      ]
    }
  }
];
