// Scam messages behind the magnifying glass. [words](kind) are what gives them away; kinds are named in `wall`.
const KM = [
  'សួស្តីបង ខ្ញុំមកពីធនាគារ XYZ។ សូម[ផ្ញើលេខកូដ OTP](code) ដែលបងទើបទទួលបាន មកខ្ញុំភ្លាមៗ។ អបអរសាទរ! អ្នកបានឈ្នះរង្វាន់ $200។ [បង់ថ្លៃសេវា $5 សិន](first) ដើម្បីបើករង្វាន់។',
  'ធ្វើការនៅផ្ទះ [រកចំណូលបាន $50](job) ក្នុងមួយថ្ងៃ។ បង់ប្រាក់កក់ $20 ជាមុន។ គណនីរបស់បងនឹងត្រូវបង្កក។ សូម[ផ្ញើលេខកូដ OTP](code) មកខ្ញុំភ្លាមៗ។',
  'នេះខាងនគរបាល។ [សូមផ្ទេរលុយ](police)មកគណនីសុវត្ថិភាពនេះ បើមិនចង់ត្រូវចាប់ខ្លួន។ អ្នកឈ្នះ iPhone មួយគ្រឿង។ [បង់ថ្លៃដឹក $15](first) ថ្ងៃនេះ ដើម្បីទទួលរង្វាន់។',
  'បងឈ្នះម៉ូតូមួយគ្រឿង! សូម[បង់ថ្លៃដឹកជញ្ជូន](first) ២០ ដុល្លារ ទើបទទួលបានរង្វាន់។ ការងារធ្វើនៅផ្ទះ ចុច like វីដេអូ [បានលុយ $50](job) ក្នុងមួយថ្ងៃ។ បង់លុយកក់ $20 សិន ដើម្បីចាប់ផ្តើម។',
];
const EN = [
  "Hi, I'm from XYZ Bank. [Send me the OTP code](code) you just received right away. You won $200! [Pay a $5 fee first](first) to get your prize.",
  'Work from home: tap Like on videos and [earn $50 a day](job). Pay a $20 deposit to start. Your account will be frozen. [Send me the OTP code](code) right away.',
  "This is the police. [Transfer your money](police) to this safe account or you will be arrested. You've won an iPhone! [Pay the $15](first) delivery fee today to get your prize.",
  "Easy job at home, [earn $50 a day](job). Pay a $20 registration fee first to start. This is bank staff. There's a problem with your account, [send me the 6-digit code](code) now.",
];
const split = (line) => line.split(/(\[[^\]]+\]\(\w+\))/).filter(Boolean).map((part) => {
  const m = part.match(/^\[(.+)\]\((\w+)\)$/);
  return m ? [m[1], m[2]] : [part];
});
export const wall = (lang) => (lang === 'km' ? KM : [EN[0], KM[1], EN[1], KM[0], EN[2], KM[3], EN[3], KM[2]]).map(split);
