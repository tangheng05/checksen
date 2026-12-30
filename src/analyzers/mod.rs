pub mod abusech;
pub mod contacts;
pub mod file;
pub mod indicators;
pub mod inside;
pub mod intent;
pub mod khqr;
pub mod link;
pub mod llm;
pub mod maker;
mod nested;
mod packed;
pub mod page;
pub mod pictures;
pub(crate) mod rar;
pub mod reputation;
pub mod scan;
pub mod senders;
pub mod sites;
pub mod text;

use khqr_core::DecodedKhqr;

use file::{Detector, FileInfo, FileKind};
use indicators::IndicatorKind;
use inside::Power;
use reputation::Threat;

use link::{LinkChecker, LinkInfo};
use llm::ScamCategory;

#[derive(Debug, Clone)]
pub struct Check {
    pub subject: Subject,
    pub signals: Vec<Signal>,
}

#[derive(Debug, Clone)]
pub enum Subject {
    Unreadable,
    Text,
    /// A shared contact card; only its number is checked, never kept.
    Contact(IndicatorKind),
    Khqr(Box<DecodedKhqr>),
    Link(LinkInfo),
    File(Box<FileInfo>),
}

impl Subject {
    /// The name stored with feedback.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::Text => "text",
            Self::Contact(_) => "contact",
            Self::Khqr(_) => "khqr",
            Self::Link(_) => "link",
            Self::File(_) => "file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    NotKhqr,
    /// A QR that signs another device in to the Telegram account that scans it.
    TelegramLogin,
    ChecksumInvalid,
    DuplicateTag,
    Malformed,
    Expired,
    Lookalike(&'static str),
    Punycode,
    NewDomain,
    /// The link shows one site and opens another.
    DisguisedLink,
    BareAddress,
    TemporarySite,
    TelegramProxy,
    Reported(u32),
    ReportedScam(IndicatorKind, u32),
    ConfirmedScam(IndicatorKind),
    OtpRequest,
    /// Asked for a door's or a ticket's code that came to the reader's phone, as relatives do too.
    EverydayCode,
    UpfrontFee,
    /// A fee asked of someone who was just told they got a job.
    HiringFee,
    MoveMoneyOut,
    AccountRental,
    AuthorityThreat,
    FamilyImpersonation,
    AccountThreat,
    LoanBait,
    JobBait,
    PrizeBait,
    InvestmentBait,
    TelegramTakeover,
    DonationRequest,
    Extortion,
    PaymentRedirect,
    FaceScan,
    RecruitmentBait,
    MalwareFile,
    GamblingBait,
    PayBeforeMeeting,
    ShopBait,
    WrongTransfer,
    ReturnTransfer,
    /// Offers to lift a transfer limit or pay back money after banks were attacked.
    BankNewsBait,
    /// A group that "moved", and wants a login or a visit to a website.
    GroupMovedBait,
    FakeTelegramUpdate,
    CardOnPhone,
    FakeAid,
    PaidProtection,
    HandOverCash,
    ForwardsCalls,
    BotAccess,
    SupplierOrder,
    LinksDevice,
    ScanToReceive,
    RomanceBait,
    FakeDocument,
    RecoveryScam,
    IdPhotoRequest,
    VoteLure,
    PayToVerify,
    PayToVerifyForWork,
    FakeHiring,
    PasteCommand,
    RemoteAccess,
    /// Told to install an office's or bank's app from outside the store.
    InstallFromLink,
    /// Told to go past the phone's warning, as testers of an honest app are too.
    PastTheWarning,
    Urgency,
    BrandClaim(&'static str),
    PasswordPage,
    /// A page under a bank's name that asks for a PIN, a code or a card.
    BankSecretPage,
    ImpersonatedAccount(&'static str),
    /// Forwarded from an account named like a brand.
    ImpersonatedSender(&'static str),
    /// Written by an account named like a brand.
    ImpersonatedWriter(&'static str),
    DisguisedFile {
        shown: FileKind,
        real: FileKind,
    },
    HiddenFileName,
    FakeBankApp(&'static str),
    DangerousFile(FileKind),
    KnownBadSite(Threat),
    KnownMalwareLink,
    ProgramInArchive,
    DisguisedInArchive {
        shown: FileKind,
        real: FileKind,
    },
    EscapingArchive,
    LockedArchive,
    LockedDocument,
    KnownMalware(Detector),
    FlaggedByFewEngines(u16),
    /// An app signed with the key of an app that is a known virus.
    VirusMaker,
    AppPower(Power),
    StealsCodes,
    /// An app whose manifest is packed so that scanners can't read it.
    TamperedApp,
    MacroDocument,
    LoadsOnOpen,
    DropsFile,
    PdfLaunch,
    PdfScript,
    SendsToAttacker,
    DownloadsProgram(FileKind),
    Model {
        category: ScamCategory,
        cited: bool,
    },
    ModelUnavailable,
}

impl Signal {
    pub fn is_hard(self) -> bool {
        matches!(
            self,
            Self::ChecksumInvalid
                | Self::DuplicateTag
                | Self::TelegramLogin
                | Self::OtpRequest
                | Self::DisguisedFile { .. }
                | Self::DisguisedInArchive { .. }
                | Self::EscapingArchive
                | Self::HiddenFileName
                | Self::FakeBankApp(_)
                | Self::KnownMalware(_)
                | Self::KnownBadSite(_)
                | Self::KnownMalwareLink
                | Self::StealsCodes
                | Self::SendsToAttacker
                | Self::ConfirmedScam(_)
        )
    }

    pub fn weight(self) -> f32 {
        match self {
            Self::NotKhqr | Self::ModelUnavailable | Self::LockedDocument => 0.0,
            // A bank's agent may use its name, but only a copycat uses the bot's.
            Self::ImpersonatedAccount("CheckSen") => 0.5,
            Self::Urgency
            | Self::PasswordPage
            | Self::ImpersonatedAccount(_)
            | Self::LockedArchive
            | Self::PdfScript
            | Self::AppPower(
                Power::DrawsOverApps
                | Power::DeviceAdmin
                | Power::InstallsApps
                | Power::ReadsNotifications
                | Power::ReadsCards,
            ) => 0.2,
            // With the bank's name, which it never comes without, this is high risk.
            Self::BankSecretPage => 0.3,
            Self::Punycode
            | Self::BareAddress
            | Self::TemporarySite
            | Self::TelegramProxy
            | Self::TamperedApp
            | Self::AccountThreat
            | Self::LoanBait
            | Self::JobBait
            | Self::PrizeBait
            | Self::InvestmentBait
            | Self::DonationRequest
            | Self::RecruitmentBait
            | Self::GamblingBait
            | Self::ShopBait
            | Self::FakeDocument
            | Self::FlaggedByFewEngines(_)
            | Self::AppPower(Power::ReadsSms | Power::ControlsScreen) => 0.4,
            Self::Malformed
            | Self::Expired
            | Self::NewDomain
            | Self::AuthorityThreat
            | Self::FamilyImpersonation
            | Self::PaymentRedirect
            | Self::FaceScan
            | Self::InstallFromLink
            | Self::PastTheWarning
            | Self::EverydayCode
            | Self::IdPhotoRequest
            | Self::VoteLure
            | Self::ReturnTransfer
            | Self::BankNewsBait
            | Self::GroupMovedBait
            | Self::FakeTelegramUpdate
            | Self::CardOnPhone
            | Self::FakeAid
            | Self::PaidProtection
            | Self::SupplierOrder
            | Self::ScanToReceive
            | Self::RomanceBait
            | Self::Model { .. } => 0.5,
            Self::Lookalike(_)
            | Self::DisguisedLink
            | Self::BrandClaim(_)
            | Self::ImpersonatedSender(_)
            | Self::ImpersonatedWriter(_)
            | Self::Reported(_)
            | Self::ReportedScam(..)
            | Self::UpfrontFee
            | Self::HiringFee
            | Self::MoveMoneyOut
            | Self::AccountRental
            | Self::TelegramTakeover
            | Self::Extortion
            | Self::PayToVerify
            | Self::PayToVerifyForWork
            | Self::FakeHiring
            | Self::PayBeforeMeeting
            | Self::WrongTransfer
            | Self::RecoveryScam
            | Self::HandOverCash
            | Self::ForwardsCalls
            | Self::BotAccess
            | Self::LinksDevice
            | Self::PasteCommand
            | Self::RemoteAccess
            | Self::MalwareFile
            | Self::VirusMaker
            | Self::DangerousFile(_)
            | Self::ProgramInArchive
            | Self::MacroDocument
            | Self::LoadsOnOpen
            | Self::DropsFile
            | Self::PdfLaunch
            | Self::DownloadsProgram(_) => 0.6,
            Self::ChecksumInvalid
            | Self::DuplicateTag
            | Self::TelegramLogin
            | Self::OtpRequest
            | Self::DisguisedFile { .. }
            | Self::DisguisedInArchive { .. }
            | Self::EscapingArchive
            | Self::HiddenFileName
            | Self::FakeBankApp(_)
            | Self::KnownMalware(_)
            | Self::KnownBadSite(_)
            | Self::KnownMalwareLink
            | Self::StealsCodes
            | Self::SendsToAttacker
            | Self::ConfirmedScam(_) => 1.0,
        }
    }
}

const TEXT_RULE_SIGNALS: [(Signal, &str); 50] = [
    (Signal::OtpRequest, "otp_request"),
    (Signal::EverydayCode, "everyday_code_request"),
    (Signal::UpfrontFee, "upfront_fee"),
    (Signal::HiringFee, "hiring_fee"),
    (Signal::MoveMoneyOut, "move_money_out"),
    (Signal::AccountRental, "account_rental"),
    (Signal::AuthorityThreat, "authority_threat"),
    (Signal::FamilyImpersonation, "family_impersonation"),
    (Signal::AccountThreat, "account_threat"),
    (Signal::LoanBait, "loan_bait"),
    (Signal::JobBait, "job_bait"),
    (Signal::PrizeBait, "prize_bait"),
    (Signal::InvestmentBait, "investment_bait"),
    (Signal::TelegramTakeover, "telegram_takeover"),
    (Signal::DonationRequest, "donation_request"),
    (Signal::Extortion, "extortion"),
    (Signal::PaymentRedirect, "payment_redirect"),
    (Signal::FaceScan, "face_scan"),
    (Signal::RecruitmentBait, "recruitment_bait"),
    (Signal::MalwareFile, "malware_file"),
    (Signal::GamblingBait, "gambling_bait"),
    (Signal::PayBeforeMeeting, "pay_before_meeting"),
    (Signal::ShopBait, "shop_bait"),
    (Signal::WrongTransfer, "wrong_transfer"),
    (Signal::ReturnTransfer, "return_transfer"),
    (Signal::BankNewsBait, "bank_news_bait"),
    (Signal::GroupMovedBait, "group_moved_bait"),
    (Signal::FakeTelegramUpdate, "fake_telegram_update"),
    (Signal::CardOnPhone, "card_on_phone"),
    (Signal::FakeAid, "fake_aid"),
    (Signal::PaidProtection, "paid_protection"),
    (Signal::HandOverCash, "hand_over_cash"),
    (Signal::ForwardsCalls, "forwards_calls"),
    (Signal::BotAccess, "bot_access"),
    (Signal::SupplierOrder, "supplier_order"),
    (Signal::LinksDevice, "links_device"),
    (Signal::ScanToReceive, "scan_to_receive"),
    (Signal::RomanceBait, "romance_bait"),
    (Signal::FakeDocument, "fake_document"),
    (Signal::RecoveryScam, "recovery_scam"),
    (Signal::IdPhotoRequest, "id_photo_request"),
    (Signal::VoteLure, "vote_lure"),
    (Signal::PasteCommand, "paste_command"),
    (Signal::RemoteAccess, "remote_access"),
    (Signal::InstallFromLink, "install_from_link"),
    (Signal::PastTheWarning, "ignore_phone_warning"),
    (Signal::PayToVerify, "pay_to_verify"),
    (Signal::PayToVerifyForWork, "pay_to_verify_for_work"),
    (Signal::FakeHiring, "fake_hiring"),
    (Signal::Urgency, "urgency"),
];

impl Signal {
    pub fn rule_name(self) -> Option<&'static str> {
        TEXT_RULE_SIGNALS
            .iter()
            .find(|(signal, _)| *signal == self)
            .map(|(_, name)| *name)
    }

    pub fn from_rule_name(name: &str) -> Option<Self> {
        TEXT_RULE_SIGNALS
            .iter()
            .find(|(_, rule)| *rule == name)
            .map(|(signal, _)| *signal)
    }

    pub fn rule_names() -> impl Iterator<Item = &'static str> {
        TEXT_RULE_SIGNALS.iter().map(|(_, name)| *name)
    }
}

/// A QR code found inside a file, whose link is judged without opening it.
pub async fn check_packed_qr(payload: &str, links: &LinkChecker) -> Check {
    match link::parse_http_url(payload) {
        Some(url) => links.check_without_visiting(url).await,
        None => khqr::check(payload),
    }
}

/// Moves being told to install an office's app to the link or file it came with, when that looks
/// bad too, so together they are High risk.
pub fn join_install(text: &mut Check, brought: &mut [Check]) {
    let asks = |signal: &Signal| *signal == Signal::InstallFromLink;
    if !text.signals.iter().any(asks) {
        return;
    }
    let looks_bad = |check: &&mut Check| {
        // A bank's name there may be the bank's own.
        let names_count = match &check.subject {
            Subject::Link(link) => !sites::opens_apps(&link.host) || link.redirected_to.is_some(),
            Subject::File(_) => true,
            _ => return false,
        };
        let counts = |signal: &&Signal| names_count || !matches!(signal, Signal::Lookalike(_));
        let mut signals = check.signals.iter().filter(counts);
        signals.any(|signal| signal.weight() >= page::LINK_LOOKS_BAD)
    };
    if let Some(check) = brought.iter_mut().find(looks_bad) {
        text.signals.retain(|signal| !asks(signal));
        check.signals.push(Signal::InstallFromLink);
    }
}
