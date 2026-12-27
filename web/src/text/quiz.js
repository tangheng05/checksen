// The bot's own quiz questions (src/verdict/quiz.rs): [is a scam, message, reason].
export const QUIZ = {
  km: [
    [true, "សួស្តី ខ្ញុំជាបុគ្គលិកធនាគារ។ គណនីរបស់អ្នកមានបញ្ហា សូមផ្ញើលេខកូដ ៦ ខ្ទង់ ដែលទើបចូលទូរស័ព្ទអ្នក មកឱ្យខ្ញុំ។", "ធនាគារមិនដែលសុំលេខកូដទេ។ អ្នកណាបានលេខកូដ អាចចូលគណនីរបស់អ្នកបាន។"],
    [false, "ឥវ៉ាន់បងនឹងដល់រសៀលនេះ។ អ្នកដឹកនឹងតេមកបងមុនពេលទៅដល់ ហើយបងបង់លុយពេលទទួលឥវ៉ាន់។", "សារនេះមិនសុំលុយមុន មិនសុំលេខកូដ ហើយគ្មាន link ឱ្យចុចទេ។ ប៉ុន្តែបង់លុយ តែបើជារបស់ដែលអ្នកបានកុម្ម៉ង់ប៉ុណ្ណោះ។"],
    [true, "សំបុត្រការខ្ញុំណាបង បើកមើលផង 👉 wedding-card.apk", "File .apk ជា app មិនមែនសំបុត្រការទេ។ វាអាចលួចលេខកូដពីទូរស័ព្ទរបស់អ្នក។"],
    [false, "សាខាធនាគារនឹងបិទនៅថ្ងៃបុណ្យជាតិ។ អ្នកនៅតែអាចប្រើ app ធនាគារលើទូរស័ព្ទបានធម្មតា។", "សារនេះមិនសុំឱ្យអ្នកចុច link ផ្ញើលេខកូដ ឬផ្ទេរលុយទេ។"],
    [true, "ជួយបោះឆ្នោតឱ្យក្មួយខ្ញុំផងបង! ចុច link នេះ រួចបញ្ចូលលេខទូរស័ព្ទ និងលេខកូដ Telegram។", "Link បោះឆ្នោតបែបនេះលួចគណនី Telegram។ កុំបញ្ចូលលេខកូដលើគេហទំព័រណាទាំងអស់។"],
  ],
  en: [
    [true, "Hello, this is bank staff. There's a problem with your account. Please send me the 6-digit code that just arrived on your phone.", "Banks never ask for your code. Whoever has the code can get into your account."],
    [false, "Your parcel will arrive this afternoon. The driver will call you before arriving, and you pay when you receive it.", "It doesn't ask for money up front or for a code, and there's no link to tap. But pay only if it's something you ordered."],
    [true, "Here's my wedding invitation, take a look 👉 wedding-card.apk", "An .apk file is an app, not an invitation. It can steal codes from your phone."],
    [false, "Bank branches will be closed on the national holiday. You can still use the bank app on your phone as usual.", "It doesn't ask you to tap a link, send a code or move money."],
    [true, "Please vote for my niece! Tap this link, then enter your phone number and Telegram code.", "Voting links like this steal Telegram accounts. Never type your code into any website."],
  ],
};
