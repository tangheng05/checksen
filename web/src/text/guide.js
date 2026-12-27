// Every walkthrough: the steps people read, and what the phone shows at each one.
// t(km, en) holds both languages; guide(lang) picks one. Replies are the bot's own words from src/verdict.rs.
class Pair { constructor(km, en) { this.km = km; this.en = en; } }
const t = (km, en) => new Pair(km, en);

const HIGH = t('🔴 ហានិភ័យខ្ពស់', '🔴 High risk');
const SUSPICIOUS = t('🟠 គួរឱ្យសង្ស័យ', '🟠 Suspicious');
const NOTHING = t('⚪ មិនទាន់រកឃើញសញ្ញាបោកប្រាស់ទេ', '⚪ No scam signs found yet');
const DONT = t('👉 កុំឆ្លើយតប កុំប្រាប់លេខកូដ ហើយកុំផ្ទេរលុយ។', "👉 Don't reply, don't share any code, and don't send money.");
const PAY = t('⚠️ មុនបង់លុយ សូមឆែកឈ្មោះអ្នកទទួល និងចំនួនលុយក្នុង app ធនាគាររបស់អ្នកជានិច្ច។', "⚠️ Before paying, always check the recipient's name and the amount in your bank app.");
const REPORT = t('🚩 រាយការណ៍ថាជាការបោកប្រាស់', '🚩 Report as a scam');
const WARN = t('📣 ប្រាប់គ្រួសារឱ្យប្រយ័ត្ន', '📣 Warn my family');
const RATE = [t('👍 ត្រូវ', '👍 Right'), t('👎 ខុស', '👎 Wrong')];

const OTP = t('សួស្តីបង ខ្ញុំមកពីធនាគារ XYZ។ សូមផ្ញើលេខកូដ OTP ដែលបងទើបទទួលបាន មកខ្ញុំភ្លាមៗ។', "Hi, I'm from XYZ Bank. Send me the OTP code you just received right away.");
const OTP_REPLY = { in: [HIGH, t('សារនេះសុំលេខកូដ OTP ឬលេខសម្ងាត់។ ធនាគារ និងក្រុមហ៊ុនពិតប្រាកដ មិនដែលសុំលេខទាំងនេះទេ។ សូមកុំប្រាប់នរណាម្នាក់ឱ្យសោះ។', "This message asks for an OTP code or password. Real banks and companies never ask for these. Don't tell anyone."), DONT], level: 'high' };
const PRIZE = t('អបអរសាទរ! អ្នកបានឈ្នះរង្វាន់ $200។ បង់ថ្លៃសេវា $5 សិន ដើម្បីបើករង្វាន់។', 'You won $200! Pay a $5 fee first to get your prize.');
const PRIZE_REPLY = { in: [HIGH, t('សារនេះឱ្យបង់លុយមុន ទើបទទួលបានកម្ចី ការងារ ឬរង្វាន់។', 'This message asks you to pay first to get a loan, a job or a prize.'), DONT], level: 'high' };
const BAD_LINK = 'xyz-verify-login.top';
const FROM_BANK = t('forward ពី XYZ Bank Support', 'Forwarded from XYZ Bank Support');
const FAMILY = t('Group គ្រួសារ', 'Family group');
const bot = (...items) => ({ view: 'chat', title: 'CheckSen', who: 'sen', items });
const group = (...items) => ({ view: 'chat', title: FAMILY, who: 'group', items });
const person = (title, ...items) => ({ view: 'chat', title, who: 'person', items });
const list = (title, rows, tap) => ({ view: 'list', title, rows, tap });

const GUIDES = [
  {
    id: 'message', name: t('ឆែកសារ', 'Check a message'),
    lead: t('ទទួលបានសារដែលមើលទៅចម្លែក? ឱ្យ CheckSen មើលសិន មុនពេលអ្នកឆ្លើយតប។', 'Got a message that feels wrong? Let CheckSen read it before you answer.'),
    steps: [
      [t('ចុចសង្កត់លើសារនោះ រួចចុច Forward។', 'Hold your finger on the message, then tap Forward.'),
        person('XYZ Bank Support', { from: OTP, menu: ['Reply', 'Copy', 'Forward'], tap: 2 })],
      [t('ជ្រើសរើស CheckSen។', 'Choose CheckSen.'),
        list('Forward to…', [['sen', 'CheckSen'], ['group', FAMILY], ['person', 'Dara']], 0)],
      [t('អានចម្លើយ។ វាប្រើពេលតែប៉ុន្មានវិនាទី។', 'Read the answer. It takes a few seconds.'),
        bot({ out: OTP, fwd: FROM_BANK }, OTP_REPLY)],
    ],
    tip: t('Copy អក្សរមក paste ផ្ញើ screenshot ឬសារសំឡេង (មិនលើស ២ នាទី) ក៏បាន។', 'You can also paste the text, or send a screenshot or a voice message of up to 2 minutes.'),
  },
  {
    id: 'answer', name: t('យល់ពីចម្លើយ', 'Read the answer'),
    lead: t('គ្រប់ចម្លើយមានទម្រង់ដូចគ្នា៖ កម្រិតហានិភ័យ មូលហេតុ និងអ្វីដែលត្រូវធ្វើ។', 'Every answer has the same three parts: the risk, the reason, and what to do.'),
    steps: [
      [t('បន្ទាត់ទី១ ប្រាប់កម្រិតហានិភ័យ៖ ក្រហម ទឹកក្រូច ឬស។', 'The first line is the risk level: red, orange or white.'),
        bot({ in: [HIGH], level: 'high' }, { in: [SUSPICIOUS], level: 'sus' }, { in: [NOTHING], level: 'none' })],
      [t('បន្ទាប់មក មូលហេតុ។ បន្ទាត់ 👉 ប្រាប់អ្វីដែលត្រូវធ្វើ។', 'Then comes the reason. The 👉 line tells you what to do.'),
        bot({ in: [SUSPICIOUS, t('សារនេះសន្យាថាមានការងារស្រួលៗ តែបានលុយច្រើនពេក ដូចជាចុចឡាយ ឬវាយអក្សរ។', 'This message promises easy work for too much money, like clicking likes or typing.'), t('👉 សូមឆែកតាមលេខ ឬ app ផ្លូវការសិន មុនពេលធ្វើតាមសារនេះ។', '👉 Check through an official number or app before you do what it asks.')], level: 'sus' })],
      [t('ពណ៌ស មិនមែនមានន័យថាគ្មានបញ្ហាទេ។ វាគ្រាន់តែមិនទាន់ឃើញសញ្ញា ដូច្នេះសូមនៅតែប្រយ័ត្ន។', "White doesn't promise the message is fine. It means no signs were found, so stay careful."),
        bot({ in: [NOTHING, t('មិនឃើញពាក្យដែលអ្នកបោកប្រាស់តែងប្រើទេ តែសូមនៅតែប្រយ័ត្ន។', 'No words that scammers usually use, but stay careful.'), PAY], level: 'none' })],
    ],
  },
  {
    id: 'qr', name: t('ឆែក QR មុនបង់លុយ', 'Check a QR before you pay'),
    lead: t('ដឹងថាលុយនឹងទៅអ្នកណា មុនពេលអ្នកស្កេន។', 'See who the money really goes to, before you scan.'),
    steps: [
      [t('ផ្ញើរូប QR ឬ screenshot មក CheckSen។ ត្រូវឱ្យឃើញ QR ទាំងមូល។', 'Send CheckSen a photo or screenshot of the QR. Make sure the whole code is visible.'),
        bot({ out: '', qr: true })],
      [t('មើលឈ្មោះអ្នកទទួល និងចំនួនលុយ។', 'Look at the name and the amount.'),
        bot({ out: '', qr: true, kept: true }, { in: [NOTHING, t('QR នេះបង់ទៅ៖ SOK DARA · 50,000 KHR', 'This QR pays: SOK DARA · 50,000 KHR'), t('👉 ឈ្មោះលើ QR អាចក្លែងបាន។ ពេលស្កេន សូមមើលឈ្មោះម្ចាស់គណនីក្នុង app ធនាគារ។', "👉 The name in a QR can be faked. When you scan it, check the account owner's name in your bank app.")], level: 'none' })],
      [t('បើ QR ត្រូវគេកែ ឬខូច ចម្លើយនឹងពណ៌ក្រហម។ កុំបង់លុយ។', "If the QR was edited or damaged, the answer is red. Don't pay."),
        bot({ in: [HIGH, t('QR នេះអាចត្រូវគេកែ ឬខូច (លេខផ្ទៀងផ្ទាត់មិនត្រូវ)។ កុំបង់ប្រាក់តាម QR នេះ។', "This QR may have been edited or damaged (its check digits don't match). Don't pay with this QR."), PAY], level: 'high' })],
    ],
  },
  {
    id: 'link', name: t('ឆែក link', 'Check a link'),
    lead: t('កុំទាន់ចុច។ CheckSen មើលជំនួសអ្នកថា link នោះនាំទៅណា។', "Don't tap it yet. CheckSen looks at where the link goes, so you don't have to."),
    steps: [
      [t('ចុចសង្កត់លើ link រួចចុច Copy។ កុំបើកវា។', "Hold your finger on the link and tap Copy. Don't open it."),
        person('Dara', { from: t('មើលនេះ ធនាគារឱ្យលុយ!', 'Look, the bank is giving out money!'), link: BAD_LINK, menu: ['Open', 'Copy', 'Forward'], tap: 1 })],
      [t('Paste វាក្នុង chat ជាមួយ CheckSen រួចផ្ញើ។', 'Paste it in your chat with CheckSen and send it.'),
        { ...bot({ out: '', link: BAD_LINK }) }],
      [t('CheckSen ប្រាប់ថាគេហទំព័រនោះក្លែងជាអ្នកណា។', 'CheckSen tells you if the site is copying someone.'),
        bot({ out: '', link: BAD_LINK, kept: true }, { in: [HIGH, t('ឈ្មោះគេហទំព័រនេះស្រដៀង XYZ តែមិនមែនគេហទំព័រផ្លូវការទេ។', "This site's name looks like XYZ, but it isn't the official site."), t('👉 កុំបើក link នេះ ហើយកុំបញ្ចូលព័ត៌មានអ្វីទាំងអស់។', "👉 Don't open this link or enter anything on it.")], level: 'high' })],
    ],
  },
  {
    id: 'file', name: t('ឆែក file ឬ app', 'Check a file or app'),
    lead: t('File .apk ក្លែងក្លាយអាចអានលេខកូដ SMS និងដកលុយពីគណនីអ្នក។ ឆែកសិន មុនបើក។', 'A fake .apk can read your SMS codes and empty your account. Check it before you open it.'),
    steps: [
      [t('កុំបើក file នោះ។ ចុចសង្កត់លើវា រួច Forward ទៅ CheckSen។', "Don't open the file. Hold your finger on it and forward it to CheckSen."),
        person('Dara', { from: '', file: ['XYZ Bank.apk', '6.2 MB'], menu: ['Reply', 'Save', 'Forward'], tap: 2 })],
      [t('ចាំបន្តិច។ វាមើលខាងក្នុង file និងស្កេនរកមេរោគ។', 'Wait a moment while it looks inside and scans for viruses.'),
        bot({ out: '', file: ['XYZ Bank.apk', '6.2 MB'] }, { in: [t('🔍 កំពុងពិនិត្យ…', '🔍 Checking…'), t('✅ ទាញយក file', '✅ Download the file'), t('⏳ ស្កេនរកមេរោគ…', '⏳ Scan for viruses…')] })],
      [t('អានចម្លើយ។ បើក្រហម លុប file នោះចោល។', 'Read the answer. If it is red, delete the file.'),
        bot({ out: '', file: ['XYZ Bank.apk', '6.2 MB'], kept: true }, { in: [HIGH, t('App នេះប្រើឈ្មោះ XYZ។ សូមដំឡើង app តែពី Play Store ឬ App Store ប៉ុណ្ណោះ។', 'This app uses the name XYZ. Only install apps from the Play Store or App Store.'), t('👉 កុំបើក ឬដំឡើង file នេះ ហើយលុបវាចោល។', "👉 Don't open or install this file. Delete it.")], level: 'high' })],
    ],
    tip: t('មេរោគថ្មីៗអាចនឹងមិនទាន់មានអ្នកស្គាល់។ បើកតែ file ពីមនុស្សដែលអ្នកទុកចិត្ត។', 'A brand-new virus may not be known yet, so only open files from people you trust.'),
  },
  {
    id: 'group', name: t('ការពារ group', 'Protect a group'),
    lead: t('ដាក់ CheckSen ក្នុង group គ្រួសារ ឬការងារ។ វានៅស្ងៀម ហើយនិយាយតែពេលឃើញការបោកប្រាស់។', 'Put CheckSen in your family or work group. It stays quiet until something looks like a scam.'),
    steps: [
      [t('បើក group ចុច Add Members រួចបញ្ចូល @CheckSen_bot។', 'Open the group, tap Add Members and add @CheckSen_bot.'),
        list('Add Members', [['sen', '@CheckSen_bot'], ['person', 'Dara'], ['person', 'Sophea']], 0)],
      [t('ដាក់វាជា admin ដើម្បីឱ្យវាមើលឃើញសារ។ ចង់ឱ្យវាលុបសារបោកប្រាស់ បើក «Delete messages»។', 'Make it an admin so it can see messages. To let it delete scams, turn on “Delete messages”.'),
        list('Admin rights', [['on', 'Delete messages'], ['off', 'Ban users'], ['off', 'Pin messages']], 0)],
      [t('ផ្ញើ /protect ក្នុង group។', 'Send /protect in the group.'),
        group({ out: '/protect' }, { in: [t('🛡 CheckSen កំពុងការពារ group នេះហើយ។', '🛡 CheckSen is now protecting this group.'), t('ខ្ញុំនឹងឆែកមើលសារ, link, សារ forward, QR, រូបភាព និង file ដោយស្ងាត់ៗ ហើយប្រាប់តែពេលឃើញអ្វីដែលទំនងជាការបោកប្រាស់ប៉ុណ្ណោះ។', "I'll quietly check messages, links, forwarded posts, QR codes, pictures and files, and only speak up when something looks like a scam.")], by: true })],
      [t('ពេលមានសារបោកប្រាស់ វាព្រមានគ្រប់គ្នា។', 'When a scam appears, it warns everyone.'),
        group({ from: PRIZE, name: 'Lucky Draw' }, { ...PRIZE_REPLY, by: true })],
      [t('ចង់ឱ្យវាលុបសារបោកប្រាស់ច្បាស់ៗ? ផ្ញើ /protect delete។', 'Want clear scams removed? Send /protect delete.'),
        group({ out: '/protect delete' }, { note: t('សារមួយត្រូវបានលុប', '1 message deleted') }, { in: [t('🗑 ខ្ញុំបានលុបសារមួយចេញពី group នេះ ព្រោះវាមានហានិភ័យខ្ពស់។', "🗑 I removed a message from this group because it's high risk.")], level: 'high', by: true })],
    ],
    tip: t('AI ជួយឆែកសារដែលអាចជាការបោកប្រាស់ក្នុង group។ មិនចង់ប្រើ AI? ផ្ញើ /protect noai។ ឆែកសារតែមួយ? Reply សារនោះដោយ /check។ បិទទាំងអស់? /unprotect។', 'AI helps check messages that might be a scam. To turn AI off, send /protect noai. To check one message, reply to it with /check. To stop, send /unprotect.'),
  },
  {
    id: 'private', name: t('ជួយមើល chat ឯកជន', 'Watch your private chats'),
    lead: t('ពេលមានគេផ្ញើការបោកប្រាស់មកអ្នក CheckSen ប្រាប់តែអ្នកម្នាក់ឯង។', 'When someone sends you a scam, CheckSen tells you, and only you.'),
    steps: [
      [t('ក្នុង Telegram ចូល Settings → Chat Automation (លើ iPhone៖ Settings → Edit → Chat Automation)។', 'In Telegram, open Settings → Chat Automation (on iPhone: Settings → Edit → Chat Automation).'),
        list('Settings', [['row', 'Privacy and Security'], ['row', 'Chat Automation'], ['row', 'Language']], 1)],
      [t('វាយ @CheckSen_bot រួចចុច Add។', 'Type @CheckSen_bot and tap Add.'),
        { ...list('Chat Automation', [['sen', 'CheckSen', 'Add']], 0), field: '@CheckSen_bot' }],
      [t('ជ្រើសរើស chat ដែលឱ្យវាឆែក។ វាមិនត្រូវការសិទ្ធិអ្វីទេ អ្នកអាចបិទទាំងអស់បាន។', "Choose which chats it may check. It needs no permissions, so you can turn them all off."),
        list('Chat Automation', [['on', t('Chat ដែលបានជ្រើសរើស', 'Chats you choose')], ['off', 'Reply to messages'], ['off', 'Delete messages']], 0)],
      [t('បើមានសារបោកប្រាស់ អ្នកទទួលបានការព្រមាននៅក្នុង chat ជាមួយ CheckSen។', 'If a scam arrives, you get a warning in your own chat with CheckSen.'),
        bot({ in: [t('🛡 ប្រយ័ត្នជាមួយ Dara', '🛡 Careful with Dara'), t('គេទើបផ្ញើសារដែលមានសញ្ញាបោកប្រាស់មកអ្នក។ បើជាមិត្តភក្តិ ឬសាច់ញាតិ សូមតេសួរគេសិន ព្រោះគណនីគេអាចត្រូវគេលួច។', "They just sent you a message with scam signs. If it's a friend or relative, call them first: their account may be stolen."), HIGH], level: 'high' })],
    ],
    tip: t('អ្នកផ្ញើមើលមិនឃើញអ្វីទេ។ សារទាំងនេះឆែកតែលើ server របស់ CheckSen មិនប្រើ AI ទេ ដូច្នេះវាចាប់បានតិចជាងពេលអ្នក forward មកផ្ទាល់។', "The other person sees nothing. These messages are checked only on CheckSen's own server, without AI, so it catches less than when you forward a message yourself."),
  },
  {
    id: 'anywhere', name: t('ឆែកក្នុង chat ណាក៏បាន', 'Check from any chat'),
    lead: t('មិនបាច់ចេញពី chat ទេ។ ល្អពេលចង់បង្ហាញចម្លើយដល់អ្នកដែលផ្ញើមក។', 'No need to leave the chat. Good for showing the answer to the person who sent it.'),
    steps: [
      [t('វាយ @CheckSen_bot ដកឃ្លា រួច paste សារ ឬ link។', 'Type @CheckSen_bot, a space, then paste the message or link.'),
        { ...person('Dara', { from: t('ខ្ញុំទទួលបានសារនេះ ពិតអត់?', 'I got this. Is it real?') }, { from: PRIZE }), typing: t('@CheckSen_bot អបអរសាទរ! អ្នកបានឈ្នះ…', '@CheckSen_bot You won $200! Pay a $5…') }],
      [t('ចុចលើចម្លើយដែលលេចឡើងខាងលើ។', 'Tap the answer that appears above.'),
        { ...person('Dara', { from: PRIZE, kept: true }), typing: t('@CheckSen_bot អបអរសាទរ! អ្នកបានឈ្នះ…', '@CheckSen_bot You won $200! Pay a $5…'), pop: [HIGH, PRIZE_REPLY.in[1]] }],
      [t('ចម្លើយត្រូវបានផ្ញើទៅក្នុង chat នោះ។', 'The answer is posted in that chat.'),
        person('Dara', { from: PRIZE, kept: true }, { ...PRIZE_REPLY, mine: true, fwd: 'via @CheckSen_bot' })],
    ],
    tip: t('នេះជាការឆែករហ័ស៖ មិនប្រើ AI ហើយមិនបើក link ទេ។ សម្រាប់ចម្លើយពេញលេញ ផ្ញើមក CheckSen ផ្ទាល់។', "This is a quick check: no AI, and links aren't opened. For the full answer, send it to CheckSen directly."),
  },
  {
    id: 'report', name: t('រាយការណ៍ និងប្រាប់អ្នកដទៃ', 'Report it and warn others'),
    lead: t('ការរាយការណ៍របស់អ្នកជួយការពារអ្នកបន្ទាប់។', 'Your report protects the next person.'),
    steps: [
      [t('ដឹងច្បាស់ថាជាការបោកប្រាស់? ចុច 🚩 ក្រោមចម្លើយ។', "Sure it's a scam? Tap 🚩 under the answer."),
        bot({ in: [HIGH, t('ឈ្មោះគេហទំព័រនេះស្រដៀង XYZ តែមិនមែនគេហទំព័រផ្លូវការទេ។', "This site's name looks like XYZ, but it isn't the official site.")], level: 'high', keys: [[REPORT], RATE, [WARN]], tap: 0 })],
      [t('ពេលមាន ៣ នាក់ផ្សេងគ្នារាយការណ៍ដូចគ្នា CheckSen ព្រមានអ្នកដទៃ។', 'Once 3 different people report the same thing, CheckSen warns everyone else.'),
        bot({ in: [t('អរគុណសម្រាប់ការរាយការណ៍។ បើមានអ្នកផ្សេងទៀតរាយការណ៍ដូចគ្នា CheckSen នឹងព្រមានអ្នកដទៃ។', 'Thanks for reporting. If others report it too, CheckSen will warn people about it.')] })],
      [t('ចុច 📣 ដើម្បីផ្ញើការព្រមានទៅគ្រួសារ។ វាមិនយកសាររបស់អ្នកទៅជាមួយទេ។', "Tap 📣 to send your family a ready-made warning. Nothing from your message is included."),
        bot({ in: [HIGH, OTP_REPLY.in[1]], level: 'high', keys: [RATE, [WARN]], tap: 2 })],
      [t('ចុច 👍 ឬ 👎 ដើម្បីប្រាប់ថាចម្លើយត្រូវ ឬខុស។', 'Tap 👍 or 👎 to say if the answer was right.'),
        bot({ in: [t('អរគុណ! មតិរបស់អ្នកជួយឱ្យ CheckSen កាន់តែប្រសើរ។', 'Thanks! This helps CheckSen get better.')] })],
    ],
  },
  {
    id: 'learn', name: t('រៀនស្គាល់ល្បិចបោក', 'Learn the tricks'),
    lead: t('ស្គាល់ល្បិចជាមុន ងាយដឹងខ្លួនជាង។', 'Once you know a trick, it is much easier to spot.'),
    steps: [
      [t('ផ្ញើ /scams ដើម្បីមើលល្បិចបោកប្រាស់ ១៣ ប្រភេទ។', 'Send /scams to see 13 common scams.'),
        bot({ out: '/scams' }, { in: [t('📚 ល្បិចបោកប្រាស់ដែលគេប្រើញឹកញាប់នៅកម្ពុជា។', '📚 Scams common in Cambodia.')], keys: [[t('🔑 លេខកូដ និង OTP', '🔑 Codes and OTPs')], [t('🎁 រង្វាន់ដែលត្រូវបង់លុយ', '🎁 Prizes that need a fee')], [t('💸 កម្ចីអនឡាញ', '💸 Online loans')]], tap: 1 })],
      [t('ចុចលើមួយ ដើម្បីមើលរបៀបគេបោក សញ្ញាសម្គាល់ និងអ្វីដែលត្រូវធ្វើ។', 'Tap one to see how it goes, how to spot it and what to do.'),
        bot({ in: [t('🎁 រង្វាន់ដែលត្រូវបង់លុយ', '🎁 Prizes that need a fee'), t('🎭 របៀបដែលគេបោក', '🎭 How it goes'), t('🔎 សញ្ញាសម្គាល់', '🔎 How to spot it'), t('👉 អ្វីដែលត្រូវធ្វើ', '👉 What to do')], keys: [[t('◀️ ល្បិចទាំងអស់', '◀️ All scams')]] })],
      [t('ផ្ញើ /quiz ដើម្បីសាកល្បង៖ បោក ឬអត់? មាន ៥ សំណួរ។', 'Send /quiz to test yourself: scam or not? Five questions.'),
        bot({ out: '/quiz' }, { in: [t('❓ បោក ឬអត់? (1/5)', '❓ Scam or not? (1/5)'), t('«ធ្វើការនៅផ្ទះ ចុច like វីដេអូ បាន $50 ក្នុងមួយថ្ងៃ។ ដាក់លុយកក់ $20 ដើម្បីចាប់ផ្តើម។»', '«Work from home: tap Like on videos and earn $50 a day. Pay a $20 deposit to start.»')], keys: [[t('🚩 បោក', '🚩 Scam'), t('👌 ធម្មតា', '👌 Ordinary')]], tap: 0 })],
    ],
  },
  {
    id: 'help', name: t('ចាញ់បោកហើយ ត្រូវធ្វើអ្វី?', 'Already caught out?'),
    lead: t('បានផ្ញើលុយ ប្រាប់លេខកូដ ឬបើក file? ធ្វើតាមនេះភ្លាម។', 'Sent money, shared a code, or opened a bad file? Do this now.'),
    steps: [
      [t('តេទៅធនាគាររបស់អ្នកភ្លាម តាមលេខក្នុង app ឬលើកាត។ សុំឱ្យគេបញ្ឈប់ការផ្ទេរ។', 'Call your bank right away, on the number in its app or on your card. Ask them to stop the transfer.'),
        { view: 'call', title: t('ធនាគាររបស់អ្នក', 'Your bank'), sub: t('លេខក្នុង app ឬលើកាត', 'The number in its app or on your card') }],
      [t('ប្រាប់ CheckSen ថាមានរឿងអ្វី។ វានឹងប្រាប់ជំហានដែលត្រូវធ្វើ។', 'Tell CheckSen what happened. It gives you the steps to follow.'),
        bot({ out: t('ខ្ញុំបានផ្ញើលុយឱ្យគេហើយ', 'I already sent them money') }, { in: [t('សូមធ្វើតាមនេះភ្លាមៗ៖', 'Do this now:'), t('1. តេទៅធនាគាររបស់អ្នកឥឡូវនេះ តាមលេខក្នុង app ឬនៅខាងក្រោយកាត ហើយសុំឱ្យគេបញ្ឈប់ការផ្ទេរ ឬបង្កកគណនី។', '1. Call your bank right away on the number in its app or on the back of your card, and ask them to stop the transfer or freeze your account.')] })],
      [t('បានបើក file? ជ្រើសរើសឧបករណ៍របស់អ្នក ដើម្បីមើលជំហាន។', 'Opened a file? Choose your device to see what to do.'),
        bot({ in: [t('🆘 តើអ្នកបើកវានៅលើឧបករណ៍អ្វី?', '🆘 Which device did you open it on?')], keys: [['📱 Android', '🍎 iPhone'], ['💻 Windows', '💻 Mac']], tap: 0 })],
    ],
    tip: t('កុំបង់លុយឱ្យអ្នកណាដែលសន្យាថាយកលុយមកវិញឱ្យ។ នោះក៏ជាការបោកប្រាស់ដែរ។', "Don't pay anyone who promises to get your money back. That's a scam too."),
  },
  {
    id: 'data', name: t('ភាសា និងទិន្នន័យរបស់អ្នក', 'Language and your data'),
    lead: t('ប្តូរភាសា មើលអ្វីដែលត្រូវរក្សាទុក ហើយលុបវាពេលណាក៏បាន។', 'Change the language, see what is kept, and delete it any time.'),
    steps: [
      [t('ផ្ញើ /lang ដើម្បីជ្រើសរើសខ្មែរ ឬអង់គ្លេស។', 'Send /lang to choose Khmer or English.'),
        bot({ out: '/lang' }, { in: [t('🌐 តើអ្នកចង់ឱ្យខ្ញុំឆ្លើយជាភាសាអ្វី?', '🌐 Which language should I reply in?')], keys: [['ខ្មែរ', 'English']], tap: 0 })],
      [t('ផ្ញើ /privacy ដើម្បីមើលអ្វីដែលត្រូវរក្សាទុក និងអ្វីដែល AI មើលឃើញ។', 'Send /privacy to see what is kept and what AI sees.'),
        bot({ out: '/privacy' }, { in: [t('🗂 អ្វីដែលខ្ញុំរក្សាទុក', '🗂 What I keep'), t('• ខ្ញុំមិនរក្សាទុកសារ រូបភាព ឬសារសំឡេងរបស់អ្នកទេ។', '• Not your messages, images or voice messages.'), t('• ភាសាដែលអ្នកប្រើ៖ ៣០ ថ្ងៃ។', '• The language you use: 30 days.')] })],
      [t('ផ្ញើ /forget ដើម្បីលុបការរាយការណ៍ សារដែលបានចែករំលែក និងភាសា។', 'Send /forget to delete your reports, anything you shared and your saved language.'),
        bot({ out: '/forget' }, { in: [t('ខ្ញុំបានលុបការរាយការណ៍របស់អ្នកចំនួន 2 រួមទាំងសារដែលអ្នកបានចែករំលែក និងភាសាដែលខ្ញុំចងចាំ រួចហើយ។', 'Deleted 2 of your reports, any message you shared, and your saved language.')] })],
    ],
  },
];

const JOB = t('ជ្រើសរើសបុគ្គលិកវាយអក្សរ និងឆាត ប្រាក់ខែ $1000 នៅប៉ោយប៉ែត។ មិនត្រូវការបទពិសោធន៍។ 097 XXX XXXX', 'Hiring typing and chat staff, salary $1000, in Poipet. No experience needed. 097 XXX XXXX');
const stepOf = (id, n) => GUIDES.find((g) => g.id === id).steps[n][1];
const DEMO = [
  { name: t('សារ', 'Message'), from: 'XYZ Bank Support', text: OTP, why: t('ធនាគារមិនដែលសុំលេខកូដ OTP ទេ។ កុំប្រាប់លេខកូដនេះទៅអ្នកណា។', "Banks never ask for your OTP code. Don't share it with anyone.") },
  { name: t('Link', 'Link'), from: 'Dara', text: t('មើលនេះ ធនាគារឱ្យលុយ!', 'Look, the bank is giving out money!'), link: BAD_LINK, why: t('ឈ្មោះគេហទំព័រនេះស្រដៀង XYZ តែមិនមែនគេហទំព័រផ្លូវការទេ។ កុំបើក link នេះ។', "This site's name looks like XYZ, but it isn't the official site. Don't open it.") },
  { name: t('File app', 'App file'), from: 'Dara', file: ['XYZ Bank.apk', '6.2 MB'], why: t('App នេះប្រើឈ្មោះ XYZ។ កុំបើក ឬដំឡើង file នេះ ហើយលុបវាចោល។', "This app uses the name XYZ. Don't open or install it. Delete it.") },
  { name: t('KHQR', 'KHQR'), from: 'Online Shop', text: t('ស្កេន KHQR នេះ ដើម្បីបង់លុយ', 'Scan this KHQR to pay'), qr: true, why: t('QR នេះអាចត្រូវគេកែ ឬខូច។ កុំបង់ប្រាក់តាម QR នេះ។', "This QR may have been edited or damaged. Don't pay with it.") },
];

const EXAMPLES = [
  { name: t('សារ', 'Messages'), guide: 'message', screen: bot({ out: OTP, fwd: FROM_BANK }, OTP_REPLY) },
  { name: t('Link', 'Links'), guide: 'link', screen: stepOf('link', 2) },
  { name: t('កូដ KHQR', 'KHQR codes'), guide: 'qr', screen: stepOf('qr', 1) },
  { name: t('File និង app', 'Files and apps'), guide: 'file', screen: stepOf('file', 2) },
  { name: t('Screenshot', 'Screenshots'), guide: 'message', screen: bot({ out: '', shot: JOB }, { in: [SUSPICIOUS, t('សារនេះសន្យាថាមានការងារស្រួលៗ តែបានលុយច្រើនពេក ដូចជាចុចឡាយ ឬវាយអក្សរ។', 'This message promises easy work for too much money, like clicking likes or typing.'), t('👉 សូមឆែកតាមលេខ ឬ app ផ្លូវការសិន មុនពេលធ្វើតាមសារនេះ។', '👉 Check through an official number or app before you do what it asks.')], level: 'sus' }) },
  { name: t('សារសំឡេង', 'Voice messages'), guide: 'message', screen: bot({ out: '', voice: '0:12' }, OTP_REPLY) },
  { name: t('លេខទូរស័ព្ទ', 'Phone numbers'), guide: 'report', screen: bot({ out: '👤 Lucky Loan · 0XX XXX 678' }, { in: [SUSPICIOUS, t('មានមនុស្ស ៤ នាក់បានរាយការណ៍ថាលេខទូរស័ព្ទក្នុងសារនេះជាការបោកប្រាស់។', '4 people reported the phone number in this message as a scam.'), t('👉 សូមឆែកតាមលេខ ឬ app ផ្លូវការសិន មុនពេលធ្វើតាមសារនេះ។', '👉 Check through an official number or app before you do what it asks.')], level: 'sus' }) },
  { name: t('ចាញ់បោកហើយ', 'Already paid?'), guide: 'help', screen: stepOf('help', 1) },
];

const COMMANDS = [
  [t('សម្រាប់អ្នក', 'For you'), [
    ['/scams', t('ល្បិចបោកប្រាស់ទូទៅ និងរបៀបសម្គាល់', 'Common scams and how to spot them')],
    ['/quiz', t('សាកល្បង៖ បោក ឬអត់?', 'Scam or not? Test yourself')],
    ['/guard', t('ជួយមើល chat ឯកជនរបស់អ្នក', 'Watch your private chats')],
    ['/lang', t('ប្តូរភាសា (ខ្មែរ ឬ English)', 'Khmer or English')],
    ['/privacy', t('អ្វីដែលរក្សាទុក និងអ្វីដែល AI មើលឃើញ', 'What is kept and what AI sees')],
    ['/forget', t('លុបការរាយការណ៍ និងសារដែលអ្នកបានចែករំលែក', 'Delete your reports and shared messages')],
    ['/help', t('មើលមុខងារទាំងអស់', 'See every feature')],
  ]],
  [t('ក្នុង group', 'In a group'), [
    ['/check', t('ឆែកសារមួយ (reply លើសារនោះ)', 'Check one message (reply to it)')],
    ['/protect', t('ជួយមើលសារបោកប្រាស់ និង file មានមេរោគ (admin)', 'Watch for scams and virus files (admins)')],
    ['/protect delete', t('លុបសារបោកប្រាស់ច្បាស់ៗ (admin)', 'Also delete clear scams (admins)')],
    ['/protect warn', t('ឈប់លុប ព្រមានតែម្យ៉ាង (admin)', 'Stop deleting, only warn (admins)')],
    ['/protect noai', t('ឈប់ប្រើ AI ក្នុង group (admin)', 'Stop using AI in the group (admins)')],
    ['/unprotect', t('បិទមុខងារនេះ (admin)', 'Turn protection off (admins)')],
  ]],
];

const pick = (value, lang) =>
  value instanceof Pair ? value[lang]
  : Array.isArray(value) ? value.map((v) => pick(v, lang))
  : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, pick(v, lang)]))
  : value;

export const guides = (lang) => pick(GUIDES, lang).map((g) => ({ ...g, steps: g.steps.map(([text, screen]) => ({ text, screen })) }));
export const commands = (lang) => pick(COMMANDS, lang);
export const examples = (lang) => pick(EXAMPLES, lang);
export const demo = (lang) => pick(DEMO, lang);

const START = [
  person('XYZ Bank Support', { from: OTP, menu: ['Forward'], tap: 0 }),
  list('Forward to…', [['sen', 'CheckSen'], ['group', FAMILY]], 0),
  bot({ in: [HIGH, DEMO[0].why], level: 'high' }),
];
export const start = (lang) => pick(START, lang);
