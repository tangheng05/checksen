//! `/family`: someone the protected person trusts is told when `/guard` finds a scam for them.
//! Both must agree, and either can stop it. Nothing here may log who they are.

pub mod alert;
mod card;
pub mod changes;
pub mod told;

use std::sync::Arc;
use std::time::Duration;

use chrono::{FixedOffset, NaiveDate, Utc};
use futures::future::join_all;
use moka::sync::Cache;
use teloxide::prelude::*;
use teloxide::types::{
    BusinessConnectionId, CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, InputFile,
    InputMedia, InputMediaPhoto, Me, MessageId, ParseMode,
};

use checksen::verdict::family::{self as words, Label};
use checksen::verdict::{Lang, Text};

use crate::banner::Banner;
use crate::bot::{self, Services};
use crate::store::Store;
use crate::store::family::{Accepted, Link, News};
use crate::{errors, press, private, share, store};

/// What `/start` gets from an invite, before its code.
pub const INVITED: &str = "family_";
const PREFIX: &str = "fam:";
const HOME: &str = "fam:home";
const NEW: &str = "fam:new";
const FOR: &str = "fam:for:";
const YES: &str = "fam:yes:";
const NO: &str = "fam:no";
const STOP: &str = "fam:stop:";
const CANCEL: &str = "fam:cancel:";
const SAY: &str = "fam:say:";
const CARD: &str = "fam:card:";
/// Asks the helpers to call about turning the guard on.
pub const HELP: &str = "fam:help";
const PAID: &str = "fam:paid";
const TALKED: &str = "fam:talked";
/// Longer than this without a sign of the guard, and "on" might not be true.
const QUIET_AFTER_DAYS: i64 = 7;
const NAME_LIMIT: Duration = Duration::from_secs(5);
const SEEN_FOR: Duration = Duration::from_secs(6 * 60 * 60);
const LINKS_KEPT_FOR: Duration = Duration::from_secs(10 * 60);
const STOPPED_FOR: Duration = Duration::from_secs(24 * 60 * 60);
const HELP_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);
const TOLD_FOR: Duration = Duration::from_secs(24 * 60 * 60);

pub struct Family {
    /// Whose guard was noted as working lately, so that isn't saved for every message.
    seen: Cache<u64, ()>,
    /// Each protected person's links, for when the database doesn't answer.
    links: Cache<u64, Arc<Vec<Link>>>,
    /// Links and who tapped Stop on them. They tell nobody anything even if that isn't saved.
    stopped: Cache<(i64, u64), ()>,
    /// Replies whose "Tell my family" was already tapped.
    told: Cache<(u64, MessageId), ()>,
    /// Who asked their helpers to call lately.
    asked: Cache<u64, ()>,
    /// News that was sent but couldn't be noted, so it isn't sent every minute.
    unnoted: Cache<(News, i64), ()>,
}

impl Default for Family {
    fn default() -> Self {
        Self {
            seen: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(SEEN_FOR)
                .build(),
            links: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(LINKS_KEPT_FOR)
                .build(),
            unnoted: Cache::builder().max_capacity(100_000).build(),
            stopped: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(STOPPED_FOR)
                .build(),
            asked: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(HELP_AGAIN_AFTER)
                .build(),
            told: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(TOLD_FOR)
                .build(),
        }
    }
}

impl Family {
    /// Who is told about this person now.
    async fn helpers(&self, protected: u64, store: &Store) -> Vec<Link> {
        let known = self.known_helpers(protected, store).await;
        known.unwrap_or_default()
    }

    /// None when the database doesn't answer and they weren't read lately.
    async fn known_helpers(&self, protected: u64, store: &Store) -> Option<Vec<Link>> {
        let read = match store.hung_lately() {
            true => None,
            false => match store.helpers_of(protected).await {
                Ok(links) => Some(links),
                Err(error) => {
                    tracing::warn!(error = errors::any(&error), "could not read family links");
                    None
                }
            },
        };
        let links = match read {
            Some(links) => {
                let links = Arc::new(links);
                self.links.insert(protected, links.clone());
                links
            }
            None => self.links.get(&protected)?,
        };
        let wanted = links.iter().filter(|link| !self.is_stopped(link));
        Some(wanted.cloned().collect())
    }

    fn stopped(&self, link: i64, by: u64) {
        self.stopped.insert((link, by), ());
    }

    /// Counts only a Stop by one of the link's own two people.
    fn is_stopped(&self, link: &Link) -> bool {
        let by = |user| self.stopped.contains_key(&(link.id, user));
        by(link.helper) || by(link.protected)
    }
}

pub fn is_family(query: CallbackQuery) -> bool {
    query.data.is_some_and(|data| data.starts_with(PREFIX))
}

/// Opens `/family`.
pub fn button(lang: Lang) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(words::BUTTON.get(lang), HOME)
}

pub fn today() -> NaiveDate {
    let cambodia = FixedOffset::east_opt(7 * 60 * 60).expect("a real offset");
    Utc::now().with_timezone(&cambodia).date_naive()
}

fn one(button: InlineKeyboardButton) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new([[button]])
}

fn callback(text: &Text, data: &str, lang: Lang) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(text.get(lang), data)
}

/// `/family` and its button.
pub async fn command(
    bot: &Bot,
    to: &Message,
    (sender, lang): (u64, Lang),
    services: &Services,
) -> ResponseResult<()> {
    let refused = match services.store.as_deref() {
        _ if !to.chat.is_private() => &words::IN_GROUP,
        None => &words::OFF,
        Some(store) => match home(bot, store, sender, lang).await {
            Ok((text, keyboard)) => {
                let page = bot::answer(bot, to, text)
                    .parse_mode(ParseMode::Html)
                    .link_preview_options(Banner::Family.above(lang));
                bot::send(page.reply_markup(keyboard)).await?;
                return Ok(());
            }
            Err(error) => {
                tracing::warn!(error = errors::any(&error), "could not read family links");
                &words::FAILED
            }
        },
    };
    bot::send(bot::answer(bot, to, refused.get(lang))).await?;
    Ok(())
}

async fn home(
    bot: &Bot,
    store: &Store,
    user: u64,
    lang: Lang,
) -> anyhow::Result<(String, InlineKeyboardMarkup)> {
    let (people, helpers, waiting) = tokio::try_join!(
        store.people_of(user),
        store.helpers_of(user),
        store.waiting_invites(user),
    )?;
    let (people_names, helper_names) = tokio::join!(
        join_all(people.iter().map(|link| name(bot, link.protected))),
        join_all(helpers.iter().map(|link| name(bot, link.helper))),
    );
    let mut rows = vec![vec![callback(&words::PROTECT_BUTTON, NEW, lang)]];
    let stop = |link: &Link, label, name: &str| {
        let text = words::stop_button(label, name, lang);
        vec![InlineKeyboardButton::callback(
            text,
            format!("{STOP}{}", link.id),
        )]
    };
    let mut listed = Vec::new();
    let working = |link: &Link| guard_of(link, today()) == words::Guard::On;
    let try_it = |link: &Link, name: &str| vec![told::try_button(link, Some(name), lang)];
    for (link, name) in people.iter().zip(people_names) {
        if working(link) {
            rows.push(try_it(link, link.label.name(lang)));
        }
        rows.push(stop(link, Some(link.label), &name));
        listed.push((link.label, name, guard_of(link, today())));
    }
    for (invite, number) in waiting.iter().zip(1..) {
        rows.push(vec![InlineKeyboardButton::callback(
            words::cancel_button(number, invite.label, lang),
            format!("{CANCEL}{}", invite.id),
        )]);
    }
    for (link, name) in helpers.iter().zip(&helper_names) {
        if working(link) {
            rows.push(try_it(link, name));
        }
        rows.push(stop(link, None, name));
    }
    let waiting: Vec<_> = waiting.iter().map(|w| (w.label, w.hours_left)).collect();
    let text = words::home(&listed, &helper_names, &waiting, lang);
    Ok((text, InlineKeyboardMarkup::new(rows)))
}

fn guard_of(link: &Link, today: NaiveDate) -> words::Guard {
    match link.last_worked {
        None => words::Guard::NotYet,
        Some(_) if !link.guard_on => words::Guard::Off,
        Some(day) if (today - day).num_days() > QUIET_AFTER_DAYS => words::Guard::Quiet(day),
        Some(_) => words::Guard::On,
    }
}

/// `/start family_…`: shows who sent the invite. Opening it changes nothing.
pub async fn open_invite(
    bot: &Bot,
    to: &Message,
    code: &str,
    (sender, lang): (u64, Lang),
    services: &Services,
) -> ResponseResult<()> {
    let refused = match services.store.as_deref() {
        _ if !to.chat.is_private() => &words::IN_GROUP,
        None => &words::OFF,
        Some(store) => match store.invite(code).await {
            Ok(Some(invite)) if invite.helper == sender => &words::OWN,
            Ok(Some(invite)) => {
                let helper = name(bot, invite.helper).await;
                if helper.trim().is_empty() {
                    // Nobody should accept without seeing who asks.
                    bot::send(bot::answer(bot, to, words::FAILED.get(lang))).await?;
                    return Ok(());
                }
                let page = bot::answer(bot, to, words::accept_page(&helper, lang))
                    .parse_mode(ParseMode::Html)
                    .reply_markup(InlineKeyboardMarkup::new([
                        [callback(
                            &words::ACCEPT_BUTTON,
                            &format!("{YES}{code}"),
                            lang,
                        )],
                        [callback(&words::DECLINE_BUTTON, NO, lang)],
                    ]));
                bot::send(page).await?;
                return Ok(());
            }
            Ok(None) => &words::GONE,
            Err(error) => {
                tracing::warn!(
                    error = errors::any(&error),
                    "could not read a family invite"
                );
                &words::FAILED
            }
        },
    };
    bot::send(bot::answer(bot, to, refused.get(lang))).await?;
    Ok(())
}

pub async fn handle_callback(
    bot: Bot,
    query: CallbackQuery,
    me: Me,
    services: Arc<Services>,
) -> ResponseResult<()> {
    let answer = || bot.answer_callback_query(query.id.clone());
    let user = query.from.id.0;
    let saved = services.store.as_deref();
    let lang = services.guard.saved_language(user, None, saved).await;
    let data = query.data.as_deref();
    let stops = data.and_then(|data| data.strip_prefix(STOP)?.parse().ok());
    if let (Some(id), Some(store)) = (stops, saved) {
        // Telegram may leave out an old message, and Stop must work all the same.
        let page = query.regular_message();
        let refused = match stop(store, id, user, &services).await {
            Ok(Some(link)) => {
                let shown = match page {
                    Some(page) => {
                        press::answer(answer()).await;
                        show_stopped(&bot, page, lang).await
                    }
                    None => {
                        let said = answer().text(words::STOPPED.get(lang));
                        press::answer(said.show_alert(true)).await;
                        Ok(())
                    }
                };
                ended(&bot, &link, user, &services).await;
                return shown;
            }
            Ok(None) => &words::NOT_ACTIVE,
            Err(error) => failed(&error, "could not stop a family link"),
        };
        press::answer(answer().text(refused.get(lang)).show_alert(true)).await;
        return Ok(());
    }
    let (Some(message), Some(data)) = (query.regular_message(), data) else {
        press::answer(answer()).await;
        return Ok(());
    };
    if data == HOME {
        press::answer(answer()).await;
        return command(&bot, message, (user, lang), &services).await;
    }
    let Some(store) = saved.filter(|_| message.chat.is_private()) else {
        press::answer(answer().text(words::OFF.get(lang))).await;
        return Ok(());
    };
    let edit = |text: String| bot.edit_message_text(message.chat.id, message.id, text);
    // A pop-up leaves the page as it is, so a second tap never hides what the first one did.
    let refused = if data == NEW {
        press::answer(answer()).await;
        bot::send(edit(words::WHO.get(lang).to_owned()).reply_markup(labels(lang))).await?;
        return Ok(());
    } else if data == NO {
        press::answer(answer()).await;
        bot::send(edit(words::DECLINED.get(lang).to_owned())).await?;
        return Ok(());
    } else if let Some(label) = data.strip_prefix(FOR).and_then(Label::parse) {
        match store.create_invite(user, label).await {
            Ok(Some(code)) => {
                press::answer(answer()).await;
                let link = format!("https://t.me/{}?start={INVITED}{code}", me.username());
                let page = edit(words::invite_ready(label, &link, lang));
                let keyboard = one(send_on(label, &link, lang)).append_row([callback(
                    &words::SEE_BUTTON,
                    HOME,
                    lang,
                )]);
                bot::send(page.reply_markup(keyboard)).await?;
                return Ok(());
            }
            Ok(None) => &words::TOO_MANY_PEOPLE,
            Err(error) => failed(&error, "could not make a family invite"),
        }
    } else if let Some(id) = data.strip_prefix(CANCEL) {
        match store.cancel_invite(user, id).await {
            Ok(cancelled) => {
                let said = match cancelled {
                    true => &words::CANCELLED,
                    false => &words::NOT_WAITING,
                };
                press::answer(answer().text(said.get(lang)).show_alert(true)).await;
                refresh_home(&bot, message, store, (user, lang)).await;
                return Ok(());
            }
            Err(error) => failed(&error, "could not cancel a family invite"),
        }
    } else if let Some(code) = data.strip_prefix(YES) {
        match store.accept_invite(code, user).await {
            Ok(Accepted::Linked(link)) => {
                press::answer(answer()).await;
                hide_buttons(&bot, message).await;
                let person = query.from.full_name();
                return joined(&bot, message, link, &person, lang, &services).await;
            }
            Ok(Accepted::Already) => &words::ALREADY,
            Ok(Accepted::Own) => &words::OWN,
            Ok(Accepted::Gone) => &words::GONE,
            Ok(Accepted::TooManyHelpers) => &words::TOO_MANY_HELPERS,
            Ok(Accepted::TooManyPeople) => &words::HELPER_IS_FULL,
            Err(error) => failed(&error, "could not accept a family invite"),
        }
    } else if data == HELP {
        let said = told::ask_for_help(&bot, user, &services).await;
        press::answer(answer().text(said.get(lang)).show_alert(true)).await;
        return Ok(());
    } else if data == TALKED {
        press::answer(answer()).await;
        return alert::talked(&bot, message, lang).await;
    } else if let Some(about) = data.strip_prefix(told::TELL) {
        let said = told::tell_family(&bot, (user, message.id), about, &services).await;
        press::answer(answer().text(said.get(lang)).show_alert(true)).await;
        return Ok(());
    } else if let Some(id) = data.strip_prefix(told::TRY).and_then(|id| id.parse().ok()) {
        let said = told::practice(&bot, id, user, &services).await;
        press::answer(answer().text(said.get(lang)).show_alert(true)).await;
        return Ok(());
    } else if data == PAID {
        press::answer(answer()).await;
        return alert::already_paid(&bot, message, lang).await;
    } else if let Some(scam) = data.strip_prefix(SAY) {
        press::answer(answer()).await;
        return alert::what_to_say(&bot, message, scam, lang).await;
    } else if let Some(scam) = data.strip_prefix(CARD) {
        press::answer(answer()).await;
        return alert::card(&bot, message, scam, lang).await;
    } else {
        &words::NOT_ACTIVE
    };
    press::answer(answer().text(refused.get(lang)).show_alert(true)).await;
    Ok(())
}

/// The pop-up already said what happened, so a page that can't be changed is left as it is.
async fn refresh_home(bot: &Bot, page: &Message, store: &Store, (user, lang): (u64, Lang)) {
    let (text, keyboard) = match home(bot, store, user, lang).await {
        Ok(home) => home,
        Err(error) => {
            tracing::warn!(error = errors::any(&error), "could not read family links");
            return;
        }
    };
    let edit = bot
        .edit_message_text(page.chat.id, page.id, text)
        .parse_mode(ParseMode::Html)
        .link_preview_options(Banner::Family.above(lang));
    if let Err(error) = bot::send(edit.reply_markup(keyboard)).await {
        let error = errors::telegram(&error);
        tracing::debug!(error, "could not refresh the family page");
    }
}

async fn stop(
    store: &Store,
    id: i64,
    user: u64,
    services: &Services,
) -> anyhow::Result<Option<Link>> {
    // Before it's saved, so nobody is told anything more even if that fails.
    services.family.stopped(id, user);
    store.stop_link(id, user).await
}

/// At once, so nobody taps Accept again while the card is made.
async fn hide_buttons(bot: &Bot, page: &Message) {
    let hidden = bot::send(bot.edit_message_reply_markup(page.chat.id, page.id)).await;
    if let Err(error) = hidden {
        let error = errors::telegram(&error);
        tracing::debug!(error, "could not hide the invite's buttons");
    }
}

fn failed(error: &anyhow::Error, what: &'static str) -> &'static Text {
    tracing::warn!(error = errors::any(error), "{what}");
    &words::FAILED
}

fn labels(lang: Lang) -> InlineKeyboardMarkup {
    let button = |label: &Label| {
        InlineKeyboardButton::callback(label.button(lang), format!("{FOR}{}", label.as_str()))
    };
    InlineKeyboardMarkup::new(
        Label::ALL
            .chunks(2)
            .map(|two| two.iter().map(button).collect::<Vec<_>>()),
    )
}

fn send_on(label: Label, link: &str, lang: Lang) -> InlineKeyboardButton {
    let button = words::send_button(label, lang);
    share::send_on(&button, link, words::SHARED.get(lang))
}

/// Tells both people that they are connected.
async fn joined(
    bot: &Bot,
    page: &Message,
    link: Link,
    person: &str,
    lang: Lang,
    services: &Services,
) -> ResponseResult<()> {
    services.family.seen.invalidate(&link.protected);
    let mut guard_on = match services.owners.state(UserId(link.protected)) {
        Some(on) => on,
        // Not heard of lately, but another helper's link may know.
        None => match services.store.as_deref() {
            Some(store) => {
                let links = services.family.helpers(link.protected, store).await;
                let mut guards = links.iter().map(|link| guard_of(link, today()));
                guards.any(|guard| guard == words::Guard::On)
            }
            None => false,
        },
    };
    if guard_on {
        let saved = save_guard(bot, UserId(link.protected), true, Some(link.id), services).await;
        guard_on = saved.is_ok();
    }
    let next = |lang| {
        let data = format!("{STOP}{}", link.id);
        let stop = one(callback(&words::STOP_BUTTON, &data, lang));
        match guard_on {
            true => one(told::try_button(&link, None, lang)).append_row([callback(
                &words::STOP_BUTTON,
                &data,
                lang,
            )]),
            false => stop,
        }
    };
    let helper = name(bot, link.helper).await;
    let text = words::accepted(&helper, guard_on, lang);
    let theirs = language(link.helper, services).await;
    let photos = card::Photos::of(bot, link.helper, link.protected, services).await;
    let (card, their_card) = tokio::join!(photos.card(lang), photos.card(theirs));
    let shown = show_connected(bot, page, text, card, next(lang), lang).await;
    if !guard_on {
        let steps = private::send_steps(bot, page.chat.id, None, (lang, true), &services.owners);
        if let Err(error) = steps.await {
            let error = errors::telegram(&error);
            tracing::debug!(error, "could not send the guard steps");
        }
    }
    let text = words::they_accepted(person, link.label, guard_on, theirs);
    tell_connected(bot, link.helper, text, their_card, next(theirs)).await;
    shown
}

/// Turns the invite into the family card, or into the plain banner without one.
async fn show_connected(
    bot: &Bot,
    page: &Message,
    text: String,
    card: Option<Vec<u8>>,
    keyboard: InlineKeyboardMarkup,
    lang: Lang,
) -> ResponseResult<()> {
    if let Some(card) = card {
        let photo = InputMediaPhoto::new(InputFile::memory(card).file_name("family.jpg"))
            .caption(text.clone())
            .parse_mode(ParseMode::Html);
        let edit = bot
            .edit_message_media(page.chat.id, page.id, InputMedia::Photo(photo))
            .reply_markup(keyboard.clone());
        match bot::send(edit).await {
            Ok(_) => return Ok(()),
            Err(error) => no_card(&error),
        }
    }
    let edit = bot
        .edit_message_text(page.chat.id, page.id, text)
        .parse_mode(ParseMode::Html)
        .link_preview_options(Banner::Connected.above(lang));
    bot::send(edit.reply_markup(keyboard)).await.map(drop)
}

async fn tell_connected(
    bot: &Bot,
    helper: u64,
    text: String,
    card: Option<Vec<u8>>,
    keyboard: InlineKeyboardMarkup,
) {
    if let Some(card) = card {
        let photo = bot
            .send_photo(
                UserId(helper),
                InputFile::memory(card).file_name("family.jpg"),
            )
            .caption(text.clone())
            .parse_mode(ParseMode::Html)
            .reply_markup(keyboard.clone());
        match bot::send(photo).await {
            Ok(_) => return,
            Err(error) => no_card(&error),
        }
    }
    tell(bot, helper, text, Some(keyboard)).await;
}

fn no_card(error: &teloxide::RequestError) {
    let error = errors::telegram(error);
    tracing::debug!(error, "could not send a family card");
}

/// Replaces the page whose Stop was tapped. A family card goes away with both its photos.
async fn show_stopped(bot: &Bot, page: &Message, lang: Lang) -> ResponseResult<()> {
    let (text, keyboard) = (words::STOPPED.get(lang), one(button(lang)));
    if page.photo().is_none() {
        let edit = bot.edit_message_text(page.chat.id, page.id, text);
        return bot::send(edit.reply_markup(keyboard)).await.map(drop);
    }
    bot::send(bot.send_message(page.chat.id, text).reply_markup(keyboard)).await?;
    if bot::send(bot.delete_message(page.chat.id, page.id))
        .await
        .is_ok()
    {
        return Ok(());
    }
    // Older than two days, so it can only be changed: to a card without the photos.
    let Some(empty) = card::Photos::default().card(lang).await else {
        return Ok(());
    };
    let empty = InputMediaPhoto::new(InputFile::memory(empty).file_name("family.jpg"));
    let edit = bot.edit_message_media(page.chat.id, page.id, InputMedia::Photo(empty));
    if let Err(error) = bot::send(edit).await {
        no_card(&error);
    }
    Ok(())
}

/// `ended` for all of someone's links, with nothing more sent about any of them from now on.
pub async fn ended_all(bot: &Bot, links: &[Link], by: u64, services: &Services) {
    for link in links {
        services.family.stopped(link.id, by);
    }
    for link in links {
        ended(bot, link, by, services).await;
    }
}

/// Tells the other person that a link ended, but not why.
pub async fn ended(bot: &Bot, link: &Link, by: u64, services: &Services) {
    services.family.stopped(link.id, by);
    if by == link.helper {
        let lang = language(link.protected, services).await;
        let helper = name(bot, link.helper).await;
        let text = words::ended_for_protected(&helper, lang);
        tell(bot, link.protected, text, None).await;
    } else {
        let lang = language(link.helper, services).await;
        let text = words::ended_for_helper(link.label, lang);
        tell(bot, link.helper, text, None).await;
    }
}

/// Saves that someone turned their guard on or off, however long it takes, and tells the helpers
/// who thought it was off.
pub fn guard_changed(bot: Bot, owner: UserId, is_on: bool, services: Arc<Services>) {
    if services.store.is_none() {
        return;
    }
    let running = services.running.clone();
    store::keep_saving(&running, "a family guard", move || {
        let (bot, services) = (bot.clone(), services.clone());
        async move {
            let _turn = services.guard.turn(("family guard", owner)).await;
            // The newest state, or this one when nothing is remembered any more.
            let on = services.owners.state(owner).unwrap_or(is_on);
            save_guard(&bot, owner, on, None, &services).await
        }
    });
}

/// Notes now and then that someone's guard works, which is also how the bot learns that it was on
/// before they had a helper.
pub fn guard_works(
    bot: &Bot,
    owner: UserId,
    connection: &BusinessConnectionId,
    services: &Arc<Services>,
) {
    let Some(store) = &services.store else {
        return;
    };
    if services.family.seen.contains_key(&owner.0) || store.hung_lately() {
        return;
    }
    services.family.seen.insert(owner.0, ());
    let (bot, connection, services) = (bot.clone(), connection.clone(), services.clone());
    let running = services.running.clone();
    running.spawn(async move {
        let _turn = services.guard.turn(("family guard", owner)).await;
        if !services.owners.is_watching(&connection) {
            return;
        }
        if let Err(error) = save_guard(&bot, owner, true, None, &services).await {
            services.family.seen.invalidate(&owner.0);
            tracing::warn!(error = errors::any(&error), "could not note a family guard");
        }
    });
}

/// `just_linked` is told another way.
async fn save_guard(
    bot: &Bot,
    owner: UserId,
    on: bool,
    just_linked: Option<i64>,
    services: &Services,
) -> anyhow::Result<()> {
    let Some(store) = services.store.as_deref() else {
        return Ok(());
    };
    let untold = store.set_family_guard(owner.0, on).await?;
    for link in untold
        .into_iter()
        .filter(|link| Some(link.id) != just_linked)
    {
        let lang = language(link.helper, services).await;
        let text = words::guard_is_on(link.label, lang);
        let keyboard = one(told::try_button(&link, None, lang));
        tell(bot, link.helper, text, Some(keyboard)).await;
    }
    Ok(())
}

async fn language(user: u64, services: &Services) -> Lang {
    let store = services.store.as_deref();
    services.guard.saved_language(user, None, store).await
}

async fn tell(bot: &Bot, user: u64, text: String, keyboard: Option<InlineKeyboardMarkup>) -> bool {
    try_tell(bot, user, text, keyboard).await.is_ok()
}

async fn try_tell(
    bot: &Bot,
    user: u64,
    text: String,
    keyboard: Option<InlineKeyboardMarkup>,
) -> ResponseResult<()> {
    let mut request = bot
        .send_message(UserId(user), text)
        .parse_mode(ParseMode::Html);
    request.reply_markup = keyboard.map(Into::into);
    let sent = bot::send(request).await;
    if let Err(error) = &sent {
        let error = errors::telegram(error);
        tracing::debug!(error, "could not tell someone about their family");
    }
    sent.map(drop)
}

/// Their name in Telegram now, which is never saved. Empty when Telegram doesn't say.
async fn name(bot: &Bot, user: u64) -> String {
    let asked = tokio::time::timeout(NAME_LIMIT, bot.get_chat(UserId(user))).await;
    let Ok(Ok(chat)) = asked.map(errors::noted) else {
        return String::new();
    };
    let names = [chat.first_name(), chat.last_name()];
    names.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use serde_json::{Value, json};
    use url::Url;

    use super::*;
    use crate::guest::tests::{Calls, dispatch, ok, read, telegram};
    use checksen::verdict;

    pub const SECRET: &str = "test-secret-that-is-at-least-32-bytes";
    pub const HELPER: &str = "Dara Sok";
    const PROTECTED: &str = "Bopha";

    /// Two people no other test uses, who read English.
    pub struct Two {
        pub services: Arc<Services>,
        pub helper: u64,
        pub protected: u64,
    }

    impl Two {
        pub fn store(&self) -> &Store {
            self.services.store.as_deref().unwrap()
        }

        async fn invited(&self) -> String {
            let invite = self.store().create_invite(self.helper, Label::Mum).await;
            invite.unwrap().unwrap()
        }

        pub async fn link(&self, helper: u64, protected: u64) -> Accepted {
            let code = self.store().create_invite(helper, Label::Other).await;
            let code = code.unwrap().unwrap();
            self.store().accept_invite(&code, protected).await.unwrap()
        }

        pub fn connection(&self, is_enabled: bool) -> teloxide::types::Update {
            connection(self.protected, is_enabled)
        }

        pub async fn linked(&self) -> Link {
            let code = self.invited().await;
            match self.store().accept_invite(&code, self.protected).await {
                Ok(Accepted::Linked(link)) => link,
                other => panic!("{other:?}"),
            }
        }

        pub async fn telegram(&self) -> (Bot, Calls) {
            telegram(accepts(self.helper)).await
        }
    }

    /// Microseconds, and always two after the last, since tests running at once ask together.
    fn unique() -> u64 {
        static LAST: Mutex<u64> = Mutex::new(0);
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
        let mut last = LAST.lock().unwrap();
        *last = (now.as_micros() as u64).max(*last + 2);
        *last
    }

    #[test]
    fn two_tests_never_share_a_person() {
        let mut taken: Vec<_> = (0..1_000).map(|_| unique()).collect();
        taken.dedup_by(|b, a| *b < *a + 2);
        assert_eq!(taken.len(), 1_000);
    }

    /// None without TEST_DATABASE_URL.
    pub async fn two() -> Option<Two> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let store = Store::connect(&url, SECRET).await.unwrap();
        let mut services = bot::tests::services();
        services.store = Some(Arc::new(store));
        let helper = unique();
        for user in [helper, helper + 1] {
            services.guard.language(user, Some(Lang::En));
        }
        Some(Two {
            services: Arc::new(services),
            helper,
            protected: helper + 1,
        })
    }

    pub fn accepts(helper: u64) -> impl Fn(&str, &Value) -> Value + Send + Sync + 'static {
        move |method, body| match method {
            "getMe" => ok(serde_json::to_value(bot::tests::me()).unwrap()),
            "getChat" if body["chat_id"] == helper => ok(json!({
                "id": helper, "type": "private", "first_name": "Dara", "last_name": "Sok",
                "accent_color_id": 0, "max_reaction_count": 11,
                "accepted_gift_types": {"unlimited_gifts": true, "limited_gifts": true,
                    "unique_gifts": true, "premium_subscription": true},
            })),
            "getChat" => ok(json!({
                "id": body["chat_id"], "type": "private", "first_name": PROTECTED,
                "accent_color_id": 0, "max_reaction_count": 11,
                "accepted_gift_types": {"unlimited_gifts": true, "limited_gifts": true,
                    "unique_gifts": true, "premium_subscription": true},
            })),
            "sendMessage" | "editMessageText" => ok(json!({
                "message_id": 60, "date": 1, "text": body["text"],
                "chat": {"id": body["chat_id"], "type": "private", "first_name": "x"},
            })),
            _ => ok(true.into()),
        }
    }

    pub async fn says(bot: &Bot, two: &Two, user: u64, kind: &str, text: &str) {
        let chat = if kind == "private" { user as i64 } else { -5 };
        let update = read(&json!({"update_id": 1, "message": {
            "message_id": 5, "date": 1, "text": text,
            "chat": {"id": chat, "type": kind, "title": "Family", "first_name": PROTECTED},
            "from": {"id": user, "is_bot": false, "first_name": PROTECTED},
            "entities": [{"type": "bot_command", "offset": 0,
                "length": text.split(' ').next().unwrap().len()}],
        }}));
        dispatch(bot, &two.services, vec![update]).await;
    }

    pub async fn taps(bot: &Bot, two: &Two, user: u64, data: &str) {
        let update = read(&json!({"update_id": 2, "callback_query": {
            "id": "q", "chat_instance": "i", "data": data,
            "from": {"id": user, "is_bot": false, "first_name": PROTECTED},
            "message": {
                "message_id": 60, "date": 1, "text": "page",
                "chat": {"id": user, "type": "private", "first_name": PROTECTED},
                "from": bot::tests::me().user,
                "reply_markup": {"inline_keyboard": [[{"text": "x", "callback_data": data}]]},
            },
        }}));
        dispatch(bot, &two.services, vec![update]).await;
    }

    pub fn texts(calls: &Calls, method: &str, chat: u64) -> Vec<String> {
        let sent = calls.of(method);
        let there = sent.iter().filter(|body| body["chat_id"] == chat);
        there
            .map(|body| body["text"].as_str().unwrap().to_owned())
            .collect()
    }

    fn pop_ups(calls: &Calls) -> Vec<Value> {
        let answers = calls.of("answerCallbackQuery");
        answers.iter().map(|body| body["text"].clone()).collect()
    }

    fn buttons(body: &Value) -> Vec<Value> {
        let rows = body["reply_markup"]["inline_keyboard"].as_array().cloned();
        rows.unwrap_or_default()
            .iter()
            .flat_map(|row| row.as_array().unwrap().clone())
            .collect()
    }

    pub const EN: Lang = Lang::En;

    #[tokio::test]
    async fn family_in_a_group_points_to_the_private_chat() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        says(&bot, &two, two.helper, "group", "/family").await;
        assert_eq!(calls.of("sendMessage")[0]["text"], words::IN_GROUP.get(EN));
    }

    #[tokio::test]
    async fn an_invite_never_opens_in_a_group() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let text = format!("/start {INVITED}{}", two.invited().await);
        says(&bot, &two, two.protected, "group", &text).await;
        assert_eq!(calls.of("sendMessage")[0]["text"], words::IN_GROUP.get(EN));
        assert!(calls.of("getChat").is_empty());
    }

    #[tokio::test]
    async fn without_a_database_it_says_so() {
        let mut services = bot::tests::services();
        services.guard.language(7, Some(EN));
        services.store = None;
        let two = Two {
            services: Arc::new(services),
            helper: 6,
            protected: 7,
        };
        let (bot, calls) = two.telegram().await;
        says(&bot, &two, 7, "private", "/family").await;
        says(&bot, &two, 7, "private", "/start family_x").await;
        taps(&bot, &two, 7, NEW).await;
        assert_eq!(texts(&calls, "sendMessage", 7), [words::OFF.get(EN); 2]);
        assert_eq!(pop_ups(&calls), [words::OFF.get(EN)]);
    }

    #[tokio::test]
    async fn a_whole_invite_connects_two_people() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        says(&bot, &two, two.helper, "private", "/family").await;
        let home = calls.of("sendMessage").remove(0);
        assert_eq!(home["text"], words::how_it_works(EN));
        taps(
            &bot,
            &two,
            two.helper,
            buttons(&home)[0]["callback_data"].as_str().unwrap(),
        )
        .await;
        let who = calls.of("editMessageText").remove(0);
        let mum = &buttons(&who)[0];
        assert_eq!(mum["text"], "👩 Mum");
        taps(
            &bot,
            &two,
            two.helper,
            mum["callback_data"].as_str().unwrap(),
        )
        .await;

        let ready = calls.of("editMessageText").remove(1);
        let share = Url::parse(buttons(&ready)[0]["url"].as_str().unwrap()).unwrap();
        let shared: Vec<_> = share.query_pairs().into_owned().collect();
        assert_eq!(shared[1].1, words::SHARED.get(EN));
        let link = Url::parse(&shared[0].1).unwrap();
        assert!(ready["text"].as_str().unwrap().ends_with(link.as_str()));
        let start = link.query().unwrap().strip_prefix("start=").unwrap();
        assert!(start.len() <= 64, "Telegram's limit");

        says(
            &bot,
            &two,
            two.protected,
            "private",
            &format!("/start {start}"),
        )
        .await;
        let page = calls.of("sendMessage").remove(1);
        assert_eq!(page["text"], words::accept_page(HELPER, EN));
        let yes = buttons(&page)[0]["callback_data"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            texts(&calls, "sendMessage", two.helper).len() == 1,
            "only opened"
        );
        taps(&bot, &two, two.protected, &yes).await;

        assert_eq!(
            texts(&calls, "editMessageText", two.protected),
            [words::accepted(HELPER, false, EN)]
        );
        assert_eq!(
            texts(&calls, "sendMessage", two.protected)[1],
            verdict::GUARD_HOW.get(EN)
        );
        assert_eq!(
            texts(&calls, "sendMessage", two.helper)[1],
            words::they_accepted(PROTECTED, Label::Mum, false, EN)
        );
        let told = calls.of("sendMessage");
        let told = told.iter().rfind(|body| body["chat_id"] == two.helper);
        assert!(
            buttons(told.unwrap())[0]["text"]
                .as_str()
                .unwrap()
                .contains("Stop")
        );

        taps(&bot, &two, two.protected, &yes).await;
        assert_eq!(pop_ups(&calls).last().unwrap(), words::GONE.get(EN));
        assert_eq!(two.store().people_of(two.helper).await.unwrap().len(), 1);
    }

    fn sent_card(body: &Value) -> Value {
        let chat: i64 = body["chat_id"].as_str().unwrap().parse().unwrap();
        ok(json!({"message_id": 60, "date": 1,
            "chat": {"id": chat, "type": "private", "first_name": "x"},
            "photo": [{"file_id": "p", "file_unique_id": "p", "file_size": 9,
                "width": 1280, "height": 720}]}))
    }

    #[tokio::test]
    async fn a_guard_another_helper_knows_of_is_not_asked_for_again() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.link(two.helper + 9_000_000_000, two.protected).await;
        let on = two.store().set_family_guard(two.protected, true).await;
        on.unwrap();
        let code = two.invited().await;
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;
        let shown = texts(&calls, "editMessageText", two.protected);
        assert_eq!(shown, [words::accepted(HELPER, true, EN)]);
        assert!(calls.of("sendAnimation").is_empty());
    }

    #[tokio::test]
    async fn an_invite_without_a_name_cannot_be_accepted() {
        let Some(two) = two().await else { return };
        let others = accepts(two.helper);
        let (bot, calls) = telegram(move |method, body| match method {
            "getChat" => {
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            }
            _ => others(method, body),
        })
        .await;
        let text = format!("/start {INVITED}{}", two.invited().await);
        says(&bot, &two, two.protected, "private", &text).await;
        let page = calls.of("sendMessage").remove(0);
        assert_eq!(page["text"], words::FAILED.get(EN));
        assert!(buttons(&page).is_empty());
    }

    #[tokio::test]
    async fn stop_works_when_telegram_leaves_the_message_out() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let data = format!("{STOP}{}", two.linked().await.id);
        let update = read(&json!({"update_id": 2, "callback_query": {
            "id": "q", "chat_instance": "i", "data": data,
            "from": {"id": two.protected, "is_bot": false, "first_name": PROTECTED},
            "message": {"message_id": 60, "date": 0,
                "chat": {"id": two.protected, "type": "private", "first_name": PROTECTED}},
        }}));
        dispatch(&bot, &two.services, vec![update]).await;
        assert_eq!(pop_ups(&calls), [words::STOPPED.get(EN)]);
        assert!(two.store().people_of(two.helper).await.unwrap().is_empty());
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), 1);
    }

    #[tokio::test]
    async fn the_card_goes_only_to_the_two_people() {
        let Some(two) = two().await else { return };
        let others = accepts(two.helper);
        let (bot, calls) = telegram(move |method, body| match method {
            "editMessageMedia" | "sendPhoto" => sent_card(body),
            _ => others(method, body),
        })
        .await;
        let code = two.invited().await;
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;

        let mut asked: Vec<_> = calls.of("getUserProfilePhotos");
        asked.sort_by_key(|body| body["user_id"].as_u64());
        let asked: Vec<_> = asked.iter().map(|body| &body["user_id"]).collect();
        assert_eq!(asked, [two.helper, two.protected]);
        let [shown] = &calls.of("editMessageMedia")[..] else {
            panic!("one card on the page")
        };
        assert_eq!(shown["chat_id"], two.protected.to_string());
        assert!(shown["media"].as_str().unwrap().contains(HELPER));
        let [told] = &calls.of("sendPhoto")[..] else {
            panic!("one card to the helper")
        };
        assert_eq!(told["chat_id"], two.helper.to_string());
        let text = words::they_accepted(PROTECTED, Label::Mum, false, EN);
        assert_eq!(told["caption"], text);
        assert!(told["reply_markup"].as_str().unwrap().contains(STOP));
        assert!(calls.of("editMessageText").is_empty());
        assert!(texts(&calls, "sendMessage", two.helper).is_empty());
    }

    #[tokio::test]
    async fn no_card_falls_back_to_the_banner() {
        let Some(two) = two().await else { return };
        let others = accepts(two.helper);
        let (bot, calls) = telegram(move |method, body| match method {
            "editMessageMedia" | "sendPhoto" => {
                json!({"ok": false, "error_code": 400, "description": "Bad Request"})
            }
            _ => others(method, body),
        })
        .await;
        let code = two.invited().await;
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;
        let page = calls.of("editMessageText").remove(0);
        assert_eq!(page["text"], words::accepted(HELPER, false, EN));
        let banner = page["link_preview_options"]["url"].as_str().unwrap();
        assert!(banner.contains("connected-en"));
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), 1);
    }

    #[tokio::test]
    async fn the_invite_never_shows_a_photo() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let text = format!("/start {INVITED}{}", two.invited().await);
        says(&bot, &two, two.protected, "private", &text).await;
        assert!(calls.of("getUserProfilePhotos").is_empty());
        assert!(calls.of("sendPhoto").is_empty());
        let page = calls.of("sendMessage").remove(0);
        assert!(page["link_preview_options"]["url"].is_null());
    }

    #[tokio::test]
    async fn stop_takes_the_card_with_both_photos_away() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let data = format!("{STOP}{}", two.linked().await.id);
        let update = read(&json!({"update_id": 2, "callback_query": {
            "id": "q", "chat_instance": "i", "data": data,
            "from": {"id": two.protected, "is_bot": false, "first_name": PROTECTED},
            "message": {
                "message_id": 61, "date": 1, "caption": "page",
                "photo": [{"file_id": "p", "file_unique_id": "p", "file_size": 9,
                    "width": 1280, "height": 720}],
                "chat": {"id": two.protected, "type": "private", "first_name": PROTECTED},
                "from": bot::tests::me().user,
                "reply_markup": {"inline_keyboard": [[{"text": "x", "callback_data": data}]]},
            },
        }}));
        dispatch(&bot, &two.services, vec![update]).await;
        assert_eq!(calls.of("deleteMessage")[0]["message_id"], 61);
        let said = texts(&calls, "sendMessage", two.protected);
        assert_eq!(said, [words::STOPPED.get(EN)]);
        assert!(two.store().people_of(two.helper).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_link_that_expired_or_was_made_up_no_longer_works() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        for code in ["", "x", "AAAAAAAAAAAAAAAAAAAAAA", "'; DROP TABLE x"] {
            let text = format!("/start {INVITED}{code}");
            says(&bot, &two, two.protected, "private", &text).await;
        }
        let shown = texts(&calls, "sendMessage", two.protected);
        assert_eq!(shown, [words::GONE.get(EN); 4]);
    }

    #[tokio::test]
    async fn the_helper_opening_their_own_link_keeps_it_usable() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let code = two.invited().await;
        let text = format!("/start {INVITED}{code}");
        says(&bot, &two, two.helper, "private", &text).await;
        taps(&bot, &two, two.helper, &format!("{YES}{code}")).await;
        assert_eq!(
            texts(&calls, "sendMessage", two.helper),
            [words::OWN.get(EN)]
        );
        assert_eq!(pop_ups(&calls), [words::OWN.get(EN)]);
        assert!(two.store().invite(&code).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn saying_no_connects_nothing_and_tells_nobody() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.invited().await;
        taps(&bot, &two, two.protected, NO).await;
        assert_eq!(
            texts(&calls, "editMessageText", two.protected),
            [words::DECLINED.get(EN)]
        );
        assert!(calls.of("sendMessage").is_empty());
        assert!(two.store().people_of(two.helper).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn being_linked_already_doubles_nothing() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        let code = two.invited().await;
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;
        assert_eq!(pop_ups(&calls), [words::ALREADY.get(EN)]);
        assert_eq!(two.store().people_of(two.helper).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_fourth_helper_and_a_sixth_person_are_refused() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let code = two.invited().await;
        for n in 2..5 {
            two.link(two.helper + n * 1_000_000_000, two.protected)
                .await;
        }
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;
        for n in 2..7 {
            two.link(two.helper, two.protected + n * 1_000_000_000)
                .await;
        }
        let another = two.protected + 9_000_000_000;
        two.services.guard.language(another, Some(EN));
        taps(&bot, &two, another, &format!("{YES}{code}")).await;
        taps(&bot, &two, two.helper, &format!("{FOR}mum")).await;
        assert_eq!(
            pop_ups(&calls),
            [
                words::TOO_MANY_HELPERS.get(EN),
                words::HELPER_IS_FULL.get(EN),
                words::TOO_MANY_PEOPLE.get(EN),
            ]
        );
    }

    #[tokio::test]
    async fn two_people_can_protect_each_other() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        let code = two.store().create_invite(two.protected, Label::Child).await;
        let yes = format!("{YES}{}", code.unwrap().unwrap());
        taps(&bot, &two, two.helper, &yes).await;
        says(&bot, &two, two.helper, "private", "/family").await;
        let shown = texts(&calls, "sendMessage", two.helper);
        let home = shown.last().unwrap();
        assert!(home.contains("You help protect:") && home.contains("Who helps you:"));
    }

    #[tokio::test]
    async fn a_sent_link_is_listed_and_can_be_cancelled() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        taps(&bot, &two, two.helper, &format!("{FOR}friend")).await;
        let ready = calls.of("editMessageText").remove(0);
        let see = buttons(&ready)[1]["callback_data"].clone();
        let code = two.invited().await;
        taps(&bot, &two, two.helper, see.as_str().unwrap()).await;
        let home = calls.of("sendMessage").remove(0);
        let waiting = [(Label::Friend, 24), (Label::Mum, 24)];
        assert_eq!(home["text"], words::home(&[], &[], &waiting, EN));
        let cancel = buttons(&home)
            .into_iter()
            .find(|button| button["text"] == words::cancel_button(2, Label::Mum, EN));
        let cancel = cancel.unwrap()["callback_data"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(cancel.len() <= 64, "Telegram's limit");

        taps(&bot, &two, two.protected, &cancel).await;
        assert!(two.store().invite(&code).await.unwrap().is_some());
        taps(&bot, &two, two.helper, &cancel).await;
        taps(&bot, &two, two.helper, &cancel).await;
        assert_eq!(
            pop_ups(&calls)[2..],
            [
                words::NOT_WAITING.get(EN),
                words::CANCELLED.get(EN),
                words::NOT_WAITING.get(EN),
            ]
        );
        let left = words::home(&[], &[], &waiting[..1], EN);
        let pages = texts(&calls, "editMessageText", two.helper);
        assert_eq!(pages[1..], [left.clone(), left]);

        let text = format!("/start {INVITED}{code}");
        says(&bot, &two, two.protected, "private", &text).await;
        let shown = texts(&calls, "sendMessage", two.protected);
        assert_eq!(shown, [words::GONE.get(EN)]);
    }

    #[tokio::test]
    async fn stopping_from_either_side_ends_it_and_tells_the_other() {
        for helper_stops in [true, false] {
            let Some(two) = two().await else { return };
            let (bot, calls) = two.telegram().await;
            let stop = format!("{STOP}{}", two.linked().await.id);
            let (by, other, told) = match helper_stops {
                true => (
                    two.helper,
                    two.protected,
                    words::ended_for_protected(HELPER, EN),
                ),
                false => (
                    two.protected,
                    two.helper,
                    words::ended_for_helper(Label::Mum, EN),
                ),
            };
            taps(&bot, &two, by, &stop).await;
            assert_eq!(
                texts(&calls, "editMessageText", by),
                [words::STOPPED.get(EN)]
            );
            assert_eq!(texts(&calls, "sendMessage", other), [told]);
            assert!(
                two.store()
                    .helpers_of(two.protected)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn an_old_button_after_the_link_ended_changes_nothing() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let link = two.linked().await;
        let stranger = two.protected + 9_000_000_000;
        two.services.guard.language(stranger, Some(EN));
        taps(&bot, &two, stranger, &format!("{STOP}{}", link.id)).await;
        assert_eq!(
            two.store().helpers_of(two.protected).await.unwrap().len(),
            1
        );
        two.store().stop_link(link.id, two.helper).await.unwrap();
        for data in [
            &format!("{STOP}{}", link.id),
            "fam:stop:x",
            "fam:for:x",
            "fam:?",
        ] {
            taps(&bot, &two, two.helper, data).await;
        }
        assert_eq!(pop_ups(&calls), [words::NOT_ACTIVE.get(EN); 5]);
        assert!(calls.of("editMessageText").is_empty());
        assert!(calls.of("sendMessage").is_empty());
    }

    #[tokio::test]
    async fn rubbish_after_family_is_a_plain_answer() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        says(&bot, &two, two.helper, "private", "/family <b>@x</b> 🙃").await;
        let shown = texts(&calls, "sendMessage", two.helper);
        assert_eq!(shown, [words::how_it_works(EN)]);
    }

    #[tokio::test]
    async fn forget_ends_every_link_and_tells_the_others() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        says(&bot, &two, two.protected, "private", "/forget").await;
        assert_eq!(
            texts(&calls, "sendMessage", two.helper),
            [words::ended_for_helper(Label::Mum, EN)]
        );
        assert!(two.store().people_of(two.helper).await.unwrap().is_empty());
    }

    fn connection(owner: u64, is_enabled: bool) -> teloxide::types::Update {
        read(&json!({"update_id": 3, "business_connection": {
            "id": format!("c{owner}"), "user_chat_id": owner, "date": 0, "is_enabled": is_enabled,
            "user": {"id": owner, "is_bot": false, "first_name": PROTECTED},
        }}))
    }

    #[tokio::test]
    async fn helpers_hear_once_when_the_guard_goes_on() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        for on in [true, false, true] {
            dispatch(&bot, &two.services, vec![connection(two.protected, on)]).await;
        }
        assert_eq!(
            texts(&calls, "sendMessage", two.helper),
            [words::guard_is_on(Label::Mum, EN)]
        );
        let link = two
            .store()
            .helpers_of(two.protected)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(guard_of(&link, today()), words::Guard::On);
    }

    #[tokio::test]
    async fn a_guard_that_was_already_on_counts_at_once() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        dispatch(&bot, &two.services, vec![connection(two.protected, true)]).await;
        let code = two.invited().await;
        taps(&bot, &two, two.protected, &format!("{YES}{code}")).await;
        assert_eq!(
            texts(&calls, "editMessageText", two.protected),
            [words::accepted(HELPER, true, EN)]
        );
        assert_eq!(
            texts(&calls, "sendMessage", two.helper),
            [words::they_accepted(PROTECTED, Label::Mum, true, EN)]
        );
        let link = two
            .store()
            .helpers_of(two.protected)
            .await
            .unwrap()
            .remove(0);
        assert!(link.guard_on);
    }

    #[tokio::test]
    async fn a_new_helper_never_takes_the_news_from_an_earlier_one() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        let earlier = two.helper + 9_000_000_000;
        two.services.guard.language(earlier, Some(EN));
        let code = two.store().create_invite(earlier, Label::Mum).await;
        let code = code.unwrap().unwrap();
        two.store()
            .accept_invite(&code, two.protected)
            .await
            .unwrap();
        let on = json!({
            "id": "c", "user_chat_id": two.protected, "date": 0, "is_enabled": true,
            "user": {"id": two.protected, "is_bot": false, "first_name": PROTECTED},
        });
        two.services
            .owners
            .update(&serde_json::from_value(on).unwrap());
        let yes = format!("{YES}{}", two.invited().await);
        taps(&bot, &two, two.protected, &yes).await;
        assert_eq!(
            texts(&calls, "sendMessage", earlier),
            [words::guard_is_on(Label::Mum, EN)]
        );
        assert_eq!(texts(&calls, "sendMessage", two.helper).len(), 1);
    }

    #[tokio::test]
    async fn a_guard_not_seen_since_a_restart_is_noted_from_the_next_message() {
        let Some(two) = two().await else { return };
        let (bot, calls) = two.telegram().await;
        two.linked().await;
        let known: teloxide::types::BusinessConnection = serde_json::from_value(json!({
            "id": "c", "user_chat_id": two.protected, "date": 0, "is_enabled": true,
            "user": {"id": two.protected, "is_bot": false, "first_name": PROTECTED},
        }))
        .unwrap();
        two.services.owners.update(&known);
        for _ in 0..3 {
            guard_works(&bot, UserId(two.protected), &known.id, &two.services);
        }
        two.services.running.close();
        two.services.running.wait().await;
        assert_eq!(
            texts(&calls, "sendMessage", two.helper),
            [words::guard_is_on(Label::Mum, EN)]
        );
    }

    #[test]
    fn a_quiet_guard_is_not_called_on() {
        let day = NaiveDate::from_ymd_opt(2027, 1, 10).unwrap();
        let link = |guard_on, days: Option<i64>| Link {
            id: 1,
            label: Label::Mum,
            helper: 1,
            protected: 2,
            guard_on,
            last_worked: days.map(|days| day - chrono::Duration::days(days)),
        };
        assert_eq!(guard_of(&link(false, None), day), words::Guard::NotYet);
        assert_eq!(guard_of(&link(true, Some(7)), day), words::Guard::On);
        assert!(matches!(
            guard_of(&link(true, Some(8)), day),
            words::Guard::Quiet(_)
        ));
        assert_eq!(guard_of(&link(false, Some(1)), day), words::Guard::Off);
    }

    #[test]
    fn every_family_button_fits_64_bytes() {
        let code = "x".repeat(22);
        for data in [format!("{YES}{code}"), format!("{STOP}{}", i64::MIN)] {
            assert!(data.len() <= 64);
        }
        for button in labels(Lang::Km).inline_keyboard.concat() {
            let button = serde_json::to_value(button).unwrap();
            assert!(button["callback_data"].as_str().unwrap().len() <= 64);
        }
    }
}
