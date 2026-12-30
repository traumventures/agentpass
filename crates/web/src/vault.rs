//! The `/vault` page: a password manager view over one vault. Lists items
//! with their plain-text metadata; every shown or copied field costs a fresh
//! passkey assertion, and only the daemon decrypts.

use std::collections::BTreeMap;

use agentpass_protocol::{EditInfo, EditOp, FlowCompletion, FlowInfo, KnownVault, SecretSummary};
use yew::prelude::*;

use crate::{api, webauthn};

/// Item types and their encrypted fields, in display order. The first one is
/// the main field (what `agentpass get` returns).
const KINDS: &[(&str, &str, &[&str])] = &[
    ("login", "Login", &["password", "totp", "note"]),
    (
        "card",
        "Card",
        &["number", "cvc", "expiry", "cardholder", "note"],
    ),
    ("note", "Note", &["note"]),
    ("totp", "One-time code", &["totp"]),
    ("secret", "Secret", &["value"]),
];

fn kind_label(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(k, ..)| *k == kind)
        .map_or("Secret", |(_, l, _)| l)
}

fn kind_fields(kind: &str) -> &'static [&'static str] {
    KINDS
        .iter()
        .find(|(k, ..)| *k == kind)
        .map_or(&["value"], |(.., f)| f)
}

fn field_label(field: &str) -> String {
    match field {
        "totp" => "One-time code".into(),
        "cvc" => "CVC".into(),
        "number" => "Card number".into(),
        "cardholder" => "Cardholder".into(),
        "expiry" => "Expiry".into(),
        other => {
            let mut c = other.chars();
            c.next()
                .map(|f| f.to_uppercase().chain(c).collect())
                .unwrap_or_default()
        }
    }
}

fn kind_of(s: &SecretSummary) -> &str {
    s.kind.as_deref().unwrap_or("secret")
}

fn input_value(e: &InputEvent) -> String {
    if let Some(i) = e.target_dyn_into::<web_sys::HtmlInputElement>() {
        i.value()
    } else if let Some(t) = e.target_dyn_into::<web_sys::HtmlTextAreaElement>() {
        t.value()
    } else {
        String::new()
    }
}

/// The token of the editor session, kept in this history entry so a reload
/// stays signed in (the session itself expires in the daemon). The query
/// (`?popup&site=…`) stays.
fn keep_token(token: &str) {
    let Some(w) = web_sys::window() else { return };
    let search = w.location().search().unwrap_or_default();
    if let Ok(h) = w.history() {
        let _ = h.replace_state_with_url(
            &wasm_bindgen::JsValue::from_str(token),
            "",
            Some(&format!("/vault{search}")),
        );
    }
}

/// Host of a URL or bare host, lowercase and without `www.`.
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim().to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_owned();
    (!host.is_empty()).then_some(host)
}

/// Whether a login saved for `item` belongs on the page at `site` (both from
/// [`host_of`]): the same host or one under the other, so a login for
/// `google.com` shows on `accounts.google.com` and the other way round. Only
/// for sorting the list; filling stays bound to the signed site (autofill).
fn same_site(site: &str, item: &str) -> bool {
    site == item || site.ends_with(&format!(".{item}")) || item.ends_with(&format!(".{site}"))
}

fn on_site(site: Option<&str>, s: &SecretSummary) -> bool {
    match (site, s.url.as_deref().and_then(host_of)) {
        (Some(site), Some(item)) => same_site(site, &item),
        _ => false,
    }
}

/// How the page names a vault: its source name, which stays unique where
/// vault names repeat across copies.
fn vault_label(v: &KnownVault) -> &str {
    if v.source.is_empty() {
        &v.name
    } else {
        &v.source
    }
}

/// The vault a new login most likely belongs in, and why: the one that has
/// this user's login for the site, else one with other logins for the site,
/// else the one saved to last, else the first. A person with a private and a
/// company vault thereby sees the right one preselected for sites they use
/// in only one of them.
fn suggest_vault(
    list: &[KnownVault],
    site: Option<&str>,
    user: Option<&str>,
    last: Option<&str>,
) -> (usize, Option<&'static str>) {
    let here = |v: &KnownVault| v.secrets.iter().filter(|s| on_site(site, s)).count();
    let same_user = |v: &KnownVault| {
        user.is_some()
            && v.secrets
                .iter()
                .any(|s| on_site(site, s) && s.username.as_deref() == user)
    };
    if let Some(i) = list.iter().position(same_user) {
        return (i, Some("This login is saved here already."));
    }
    let most = list
        .iter()
        .enumerate()
        .filter(|(_, v)| here(v) > 0)
        .max_by_key(|(i, v)| (here(v), std::cmp::Reverse(*i)));
    if let Some((i, _)) = most {
        return (i, Some("Has other logins for this site."));
    }
    if let Some(i) = last.and_then(|p| list.iter().position(|v| v.path == p)) {
        return (i, Some("Where you saved last."));
    }
    (0, None)
}

const LAST_VAULT: &str = "agentpass.save-vault";

fn last_vault() -> Option<String> {
    web_sys::window()?
        .local_storage()
        .ok()??
        .get_item(LAST_VAULT)
        .ok()?
}

fn remember_vault(path: &str) {
    if let Some(Ok(Some(store))) = web_sys::window().map(|w| w.local_storage()) {
        let _ = store.set_item(LAST_VAULT, path);
    }
}

pub(crate) fn icon(name: &str) -> Html {
    let paths = match name {
        "key" => html! { <>
            <rect x="7" y="2" width="10" height="13" rx="2.5" />
            <path d="M10 15v5a2 2 0 0 0 4 0v-5" />
            <path d="M10 6h4" />
        </> },
        "fingerprint" => html! { <>
            <path d="M12 11v3a8 8 0 0 1-1.5 4.7" />
            <path d="M8.5 9.5A3.5 3.5 0 0 1 15.5 11v1.5a12 12 0 0 1-.8 4.4" />
            <path d="M5.5 15.5A10 10 0 0 0 6 12V11a6 6 0 0 1 10.2-4.3" />
            <path d="M18.6 9.5c.3.5.4 1 .4 1.5v1a16 16 0 0 1-.6 4.5" />
            <path d="M3.5 9.5a9 9 0 0 1 3-4.6A8.9 8.9 0 0 1 12 3" />
        </> },
        "lock" => html! { <>
            <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
            <path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
        </> },
        "eye" => html! { <>
            <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" />
            <circle cx="12" cy="12" r="3" />
        </> },
        "eye-off" => html! { <>
            <path d="M3 3l18 18" />
            <path d="M10.6 5.1A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2" />
            <path d="M6.6 6.6C3.9 8.4 2 12 2 12s3.5 7 10 7a10 10 0 0 0 5.4-1.6" />
            <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
        </> },
        _ => html! { <>
            <rect x="9" y="9" width="12" height="12" rx="2" />
            <path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" />
        </> },
    };
    html! {
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
            stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            { paths }
        </svg>
    }
}

/// `scheme://host[:port]` of a URL, for the URL of a new login.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    (!authority.is_empty())
        .then(|| format!("{}://{}", scheme.to_lowercase(), authority.to_lowercase()))
}

fn decode(v: &str) -> Option<String> {
    js_sys::decode_uri_component(&v.replace('+', " "))
        .ok()
        .and_then(|s| s.as_string())
}

/// `?popup&site=<url>`: the compact view a browser shows over a page (Werk
/// Desktop's password button), with the logins for that page first.
/// `&save&user=<name>` opens it on a new login for that site instead (Werk
/// Desktop's offer after a sign-in): the person types the password here, so it
/// reaches the vault without passing through the browser that offered it.
/// Saving needs no passkey (see [`api::create_item`]).
#[derive(Clone, Default, PartialEq)]
pub struct Popup {
    pub on: bool,
    pub site: Option<String>,
    /// Origin of `site`, the URL a saved login gets.
    pub origin: Option<String>,
    pub save: bool,
    pub user: Option<String>,
}

impl Popup {
    pub fn from_location() -> Self {
        let search = web_sys::window()
            .and_then(|w| w.location().search().ok())
            .unwrap_or_default();
        let mut p = Popup::default();
        for part in search.trim_start_matches('?').split('&') {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            match k {
                "popup" => p.on = true,
                "save" => p.save = true,
                "site" => {
                    let url = decode(v);
                    p.site = url.as_deref().and_then(host_of);
                    p.origin = url.as_deref().and_then(origin_of);
                }
                "user" => {
                    p.user = decode(v)
                        .map(|u| u.trim().to_owned())
                        .filter(|u| !u.is_empty())
                }
                _ => {}
            }
        }
        p.save &= p.on && p.site.is_some();
        p
    }

    /// The new login `?save` starts from: the site's origin, the user name the
    /// page had, and a name no item has yet in any vault, so it stays free
    /// when the person picks another one.
    fn draft(&self, list: &[KnownVault]) -> Option<SecretSummary> {
        let host = self.site.clone().filter(|_| self.save)?;
        let free = |k: &String| !list.iter().any(|v| v.secrets.iter().any(|s| s.key == *k));
        let key = std::iter::once(host.clone())
            .chain((2..).map(|n| format!("{host}-{n}")))
            .find(free)?;
        Some(SecretSummary {
            key,
            kind: Some("login".into()),
            url: self.origin.clone(),
            username: self.user.clone(),
            ..SecretSummary::default()
        })
    }

    /// Leaves the popup: Werk Desktop hides its layer when the page goes to
    /// `about:blank`; a normal tab cannot be closed by script and just ends there.
    pub fn close() {
        if let Some(w) = web_sys::window() {
            let _ = w.location().replace("about:blank");
        }
    }
}

async fn copy(text: &str) -> Result<(), String> {
    let clip = web_sys::window()
        .ok_or("no window")?
        .navigator()
        .clipboard();
    wasm_bindgen_futures::JsFuture::from(clip.write_text(text))
        .await
        .map(|_| ())
        .map_err(|_| {
            "The browser did not allow copying. Show the value and copy it by hand.".into()
        })
}

/// A random password from `set`, without modulo bias.
pub fn generate(len: usize, symbols: bool) -> String {
    const ALNUM: &str = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const SYMBOLS: &str = "-_.:!?#%+=@";
    let set: Vec<char> = ALNUM
        .chars()
        .chain(SYMBOLS.chars().filter(|_| symbols))
        .collect();
    let limit = 256 - 256 % set.len();
    let crypto = web_sys::window().and_then(|w| w.crypto().ok());
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        let Some(c) = &crypto else { break };
        if c.get_random_values_with_u8_array(&mut buf).is_err() {
            break;
        }
        for b in buf {
            if (b as usize) < limit && out.len() < len {
                out.push(set[b as usize % set.len()]);
            }
        }
    }
    out
}

#[derive(Properties, PartialEq)]
pub struct VaultPageProps {
    pub token: Option<String>,
    pub popup: Popup,
}

#[derive(Clone, PartialEq)]
enum Stage {
    Loading,
    Pick(Vec<KnownVault>),
    Locked(Box<EditInfo>, String),
    Open(Box<EditInfo>, String),
    Fatal(String),
}

#[function_component(VaultPage)]
pub fn vault_page(props: &VaultPageProps) -> Html {
    let stage = use_state(|| Stage::Loading);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);
    // The item picked in the list of all sources, selected once its vault is open.
    let want = use_state(|| None::<String>);
    // The label of the vault picked from the list, shown while it asks for the passkey.
    let target = use_state(|| None::<String>);
    // The form for a new item, open from the start for a save offer.
    let adding = use_state(|| props.popup.save);

    let load = {
        let stage = stage.clone();
        Callback::from(move |token: String| {
            let stage = stage.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::flow_info(&token).await {
                    Ok(FlowInfo::Edit(info)) if info.open => {
                        stage.set(Stage::Open(Box::new(info), token))
                    }
                    Ok(FlowInfo::Edit(info)) => stage.set(Stage::Locked(Box::new(info), token)),
                    Ok(_) => stage.set(Stage::Fatal("This link is not a vault link.".into())),
                    Err(_) => stage.set(match api::vaults().await {
                        Ok(list) => Stage::Pick(list),
                        Err(e) => Stage::Fatal(e),
                    }),
                }
            });
        })
    };

    {
        let (stage, load) = (stage.clone(), load.clone());
        // A save offer starts at its form even where a session is still open.
        let token = props.token.clone().filter(|_| !props.popup.save);
        use_effect_with((), move |_| match token {
            Some(t) => load.emit(t),
            None => wasm_bindgen_futures::spawn_local(async move {
                stage.set(match api::vaults().await {
                    Ok(list) => Stage::Pick(list),
                    Err(e) => Stage::Fatal(e),
                });
            }),
        });
    }

    match &*stage {
        Stage::Loading => html! { <p class="muted">{ "Loading…" }</p> },
        Stage::Fatal(e) => html! {
            <>
                <h1>{ "Vault not available" }</h1>
                <p class="error">{ e }</p>
            </>
        },
        Stage::Pick(list) => {
            let open = {
                let (load, error, want) = (load.clone(), error.clone(), want.clone());
                let (target, list) = (target.clone(), list.clone());
                Callback::from(move |(path, key): (String, Option<String>)| {
                    let (load, error, want) = (load.clone(), error.clone(), want.clone());
                    target.set(
                        list.iter()
                            .find(|v| v.path == path)
                            .map(|v| vault_label(v).to_owned()),
                    );
                    wasm_bindgen_futures::spawn_local(async move {
                        match api::open_vault(&path).await {
                            Ok(token) => {
                                keep_token(&token);
                                want.set(key);
                                load.emit(token);
                            }
                            Err(e) => error.set(Some(e)),
                        }
                    });
                })
            };
            let on_cancel = if props.popup.save {
                Callback::from(|_| Popup::close())
            } else {
                let adding = adding.clone();
                Callback::from(move |_| adding.set(false))
            };
            html! {
                <>
                    if list.is_empty() {
                        <h1>{ "Vaults" }</h1>
                        <p class="muted">{ "No vault yet. Create one with " }<code>{ "agentpass setup" }</code>{ "." }</p>
                    } else if *adding {
                        <SavePage list={list.clone()} popup={props.popup.clone()} {open} {on_cancel} />
                    } else {
                        <AllItems list={list.clone()} popup={props.popup.clone()} {open}
                            on_new={ { let adding = adding.clone(); Callback::from(move |_| adding.set(true)) } } />
                    }
                    if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
                </>
            }
        }
        Stage::Locked(info, token) => {
            let onclick = {
                let (stage, busy, error) = (stage.clone(), busy.clone(), error.clone());
                let (info, token) = (info.clone(), token.clone());
                Callback::from(move |_: MouseEvent| {
                    busy.set(true);
                    error.set(None);
                    let (stage, busy, error, info, token) = (
                        stage.clone(),
                        busy.clone(),
                        error.clone(),
                        info.clone(),
                        token.clone(),
                    );
                    wasm_bindgen_futures::spawn_local(async move {
                        let r = async {
                            let out = webauthn::evaluate(&*info).await?;
                            api::complete(
                                &token,
                                &FlowCompletion::EditAuth {
                                    credential_id: out.credential_id,
                                    prf_output: out.prf_output,
                                },
                            )
                            .await
                        }
                        .await;
                        busy.set(false);
                        match r {
                            Ok(_) => stage.set(Stage::Open(info, token)),
                            Err(e) => error.set(Some(e)),
                        }
                    });
                })
            };
            html! {
                <>
                    <h1>{ target.as_deref().unwrap_or(&info.vault.name) }</h1>
                    <p>{ "Confirm with your passkey to open the vault. Each value you show or copy asks for the passkey again." }</p>
                    if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
                    <button class="primary" {onclick} disabled={*busy}>
                        { if *busy { "Waiting for passkey…" } else { "Open with passkey" } }
                    </button>
                    <p class="hint muted">{ "Opening the vault here does not unlock it for agents." }</p>
                </>
            }
        }
        Stage::Open(info, token) => html! {
            <VaultView info={(**info).clone()} token={token.clone()} popup={props.popup.clone()} want={(*want).clone()} />
        },
    }
}

/// Back to the list of every source's items: the same address without the
/// kept session and the save offer, so the page starts over at the list.
fn all_sources() {
    let Some(w) = web_sys::window() else { return };
    let search = w.location().search().unwrap_or_default();
    let rest: Vec<&str> = search
        .trim_start_matches('?')
        .split('&')
        .filter(|p| !p.is_empty() && *p != "save")
        .collect();
    let query = if rest.is_empty() {
        String::new()
    } else {
        format!("?{}", rest.join("&"))
    };
    let _ = w.location().replace(&format!("/vault{query}"));
}

#[derive(Properties, PartialEq)]
struct SavePageProps {
    list: Vec<KnownVault>,
    popup: Popup,
    open: Callback<(String, Option<String>)>,
    on_cancel: Callback<()>,
}

/// This user's login for the site, if a vault has it: its vault and name.
fn saved_login<'a>(list: &'a [KnownVault], popup: &Popup) -> Option<(&'a KnownVault, &'a str)> {
    let user = popup.user.as_deref()?;
    list.iter().find_map(|v| {
        v.secrets
            .iter()
            .find(|s| on_site(popup.site.as_deref(), s) && s.username.as_deref() == Some(user))
            .map(|s| (v, s.key.as_str()))
    })
}

/// A new item for any vault, the likeliest preselected. No vault is opened
/// for it, so there is no passkey; only showing a saved item asks for one.
#[function_component(SavePage)]
fn save_page(p: &SavePageProps) -> Html {
    let first = use_memo((p.list.clone(), p.popup.clone()), |(list, popup)| {
        suggest_vault(
            list,
            popup.site.as_deref(),
            popup.user.as_deref(),
            last_vault().as_deref(),
        )
    });
    let (first, why) = *first;
    let chosen = use_state(|| {
        p.list
            .get(first)
            .map(|v| v.path.clone())
            .unwrap_or_default()
    });
    let saving = use_state(|| false);
    let failed = use_state(|| None::<String>);
    let done = use_state(|| None::<String>);
    // Werk Desktop offers a login it could not look up too; the person may still want a second one.
    let anyway = use_state(|| false);

    let show_all = Callback::from(|_: MouseEvent| all_sources());
    if let Some(message) = &*done {
        return html! {
            <div class="save-page">
                <h2>{ "Saved" }</h2>
                <p class="notice" role="status">{ message }</p>
                <div class="actions">
                    if p.popup.on {
                        <button class="primary small" onclick={Callback::from(|_: MouseEvent| Popup::close())}>{ "Done" }</button>
                    }
                    <button class="btn ghost" onclick={show_all}>{ "Show all items" }</button>
                </div>
            </div>
        };
    }
    if let Some((v, key)) = saved_login(&p.list, &p.popup).filter(|_| p.popup.save && !*anyway) {
        let onshow = {
            let (open, path, key) = (p.open.clone(), v.path.clone(), key.to_owned());
            Callback::from(move |_: MouseEvent| open.emit((path.clone(), Some(key.clone()))))
        };
        let onanyway = {
            let anyway = anyway.clone();
            Callback::from(move |_: MouseEvent| anyway.set(true))
        };
        return html! {
            <div class="save-page">
                <h2>{ "This login is saved already" }</h2>
                <p>{ "It is " }<strong>{ key }</strong>{ " in " }<strong>{ vault_label(v) }</strong>{ "." }</p>
                <div class="actions">
                    <button class="primary small" onclick={p.on_cancel.reform(|_| ())}>{ "Done" }</button>
                    <button class="btn ghost" onclick={onshow}>{ "Show it" }</button>
                    <button class="btn ghost" onclick={onanyway}>{ "Save another" }</button>
                </div>
            </div>
        };
    }

    let onchange = {
        let (chosen, failed) = (chosen.clone(), failed.clone());
        Callback::from(move |e: Event| {
            if let Some(s) = e.target_dyn_into::<web_sys::HtmlSelectElement>() {
                chosen.set(s.value());
                failed.set(None);
            }
        })
    };
    let on_save = {
        let (chosen, saving, failed, done) =
            (chosen.clone(), saving.clone(), failed.clone(), done.clone());
        Callback::from(move |(ops, _): (Vec<EditOp>, Sel)| {
            let (path, saving, failed, done) = (
                (*chosen).clone(),
                saving.clone(),
                failed.clone(),
                done.clone(),
            );
            saving.set(true);
            failed.set(None);
            wasm_bindgen_futures::spawn_local(async move {
                match api::create_item(&path, ops).await {
                    Ok(res) => {
                        remember_vault(&path);
                        done.set(Some(res.message));
                    }
                    Err(e) => failed.set(Some(e)),
                }
                saving.set(false);
            });
        })
    };
    let options = p.list.iter().map(|v| {
        html! {
            <option value={v.path.clone()} selected={v.path == *chosen}>
                { format!("{} · {}, {} items", vault_label(v), v.kind, v.secret_count) }
            </option>
        }
    });
    let picked = p.list.iter().find(|v| v.path == *chosen);
    let hint = why.filter(|_| p.list.get(first).is_some_and(|v| v.path == *chosen));
    let target = html! {
        <label class="field">
            <span>{ "Vault" }</span>
            if p.list.len() > 1 {
                <select {onchange} aria-label="Vault to save into">{ for options }</select>
                if let Some(hint) = hint { <small class="muted">{ hint }</small> }
            } else if let Some(v) = picked {
                <strong>{ vault_label(v) }</strong>
            }
        </label>
    };
    let taken: Vec<String> = picked
        .map(|v| v.secrets.iter().map(|s| s.key.clone()).collect())
        .unwrap_or_default();
    html! {
        <div class="save-page">
            <ItemForm existing={None::<SecretSummary>} draft={p.popup.draft(&p.list)} {taken} {target}
                failed={(*failed).clone()} saving={*saving} {on_save} on_cancel={p.on_cancel.clone()} />
        </div>
    }
}

#[derive(Properties, PartialEq)]
struct AllItemsProps {
    list: Vec<KnownVault>,
    popup: Popup,
    /// Opens a vault (its path), with the item to show first.
    open: Callback<(String, Option<String>)>,
    on_new: Callback<()>,
}

/// Every known source's items in one list from their plain-text metadata, the
/// tab's site first. Picking one opens its vault, which asks for the passkey.
#[function_component(AllItems)]
fn all_items(props: &AllItemsProps) -> Html {
    let query = use_state(String::new);
    let q = query.to_lowercase();
    let several = props.list.len() > 1;
    let items: Vec<(&KnownVault, &SecretSummary)> = props
        .list
        .iter()
        .flat_map(|v| v.secrets.iter().map(move |s| (v, s)))
        .filter(|(v, s)| {
            q.is_empty()
                || s.key.to_lowercase().contains(&q)
                || v.name.to_lowercase().contains(&q)
                || s.url
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.username
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.labels.iter().any(|l| l.to_lowercase().contains(&q))
        })
        .collect();
    let row = |(v, s): &(&KnownVault, &SecretSummary)| {
        let onclick = {
            let (open, path, key) = (props.open.clone(), v.path.clone(), s.key.clone());
            Callback::from(move |_: MouseEvent| open.emit((path.clone(), Some(key.clone()))))
        };
        let sub = s
            .username
            .clone()
            .or_else(|| s.url.clone())
            .unwrap_or_default();
        let access = match s.agents.as_deref() {
            Some("fill") => "agents fill",
            Some("none") => "people only",
            _ => "",
        };
        html! {
            <button class="vault-row" {onclick}>
                <span class="kind">
                    { kind_label(kind_of(s)) }
                    if several { { " · " }{ &v.name } }
                    if !access.is_empty() { { " · " }{ access } }
                </span>
                <strong>{ &s.key }</strong>
                if !sub.is_empty() { <small class="muted">{ sub }</small> }
            </button>
        }
    };
    let site = props.popup.site.as_deref();
    let (here, rest): (Vec<_>, Vec<_>) = items.into_iter().partition(|(_, s)| on_site(site, s));
    let list = match site {
        None => html! { <>{ for rest.iter().map(&row) }</> },
        Some(host) => html! { <>
            <div class="vault-group">{ "This site" }<span>{ host }</span></div>
            if here.is_empty() { <p class="vault-empty muted">{ "Nothing saved for this site." }</p> }
            { for here.iter().map(&row) }
            if !rest.is_empty() { <div class="vault-group">{ "All items" }</div> }
            { for rest.iter().map(&row) }
        </> },
    };
    let vaults = props.list.iter().map(|v| {
        let onclick = {
            let (open, path) = (props.open.clone(), v.path.clone());
            Callback::from(move |_: MouseEvent| open.emit((path.clone(), None)))
        };
        html! {
            <button class="vault-row" {onclick}>
                <strong>{ &v.name }</strong>
                <small class="muted">{ format!("{} items", v.secret_count) }</small>
            </button>
        }
    });
    let oninput = {
        let query = query.clone();
        Callback::from(move |e: InputEvent| query.set(input_value(&e)))
    };
    let onkeydown = {
        let query = query.clone();
        Callback::from(move |e: KeyboardEvent| {
            if e.key() == "Escape" && !query.is_empty() {
                e.prevent_default();
                e.stop_propagation();
                query.set(String::new());
            }
        })
    };
    let popup = props.popup.on;
    html! {
        <div class={classes!("vault-app", popup.then_some("popup"))}>
            <aside class="vault-side">
                <div class="vault-head">
                    <strong>{ "All sources" }</strong>
                    if !popup { <button class="primary small" onclick={props.on_new.reform(|_| ())}>{ "New" }</button> }
                </div>
                <input class="vault-search" type="search" placeholder="Search every source" value={(*query).clone()}
                    {oninput} {onkeydown} autofocus={popup} />
                <div class="vault-items">{ list }</div>
            </aside>
            <section class="vault-detail">
                <p class="muted">{ "Choose an item: its vault opens with your passkey. Or open a whole source:" }</p>
                <div class="vault-items">{ for vaults }</div>
            </section>
        </div>
    }
}

#[derive(Clone, PartialEq)]
enum Sel {
    None,
    Item(String),
    New,
    Edit(String),
}

#[derive(Properties, PartialEq)]
struct ViewProps {
    info: EditInfo,
    token: String,
    popup: Popup,
    /// The item to show first (picked in the list of all sources).
    #[prop_or_default]
    want: Option<String>,
}

#[function_component(VaultView)]
fn vault_view(props: &ViewProps) -> Html {
    let vault = use_state(|| props.info.vault.clone());
    let query = use_state(String::new);
    let sel = {
        let first = props.popup.site.as_deref().and_then(|site| {
            let secrets = &props.info.vault.secrets;
            secrets
                .iter()
                .find(|s| on_site(Some(site), s))
                .map(|s| s.key.clone())
        });

        let want = props
            .want
            .clone()
            .filter(|k| props.info.vault.secrets.iter().any(|s| s.key == *k));
        use_state(move || want.or(first).map_or(Sel::None, Sel::Item))
    };

    let shown = use_state(BTreeMap::<String, (String, Option<u64>)>::new);
    let busy = use_state(|| None::<String>);
    let error = use_state(|| None::<String>);
    let notice = use_state(|| None::<String>);

    let select = {
        let (sel, shown, error, notice) =
            (sel.clone(), shown.clone(), error.clone(), notice.clone());
        Callback::from(move |s: Sel| {
            shown.set(BTreeMap::new());
            error.set(None);
            notice.set(None);
            sel.set(s);
        })
    };

    // Show (copy = false) or copy one field; each costs a passkey touch.
    let reveal = {
        let (shown, busy, error, notice) =
            (shown.clone(), busy.clone(), error.clone(), notice.clone());
        let (info, token) = (props.info.clone(), props.token.clone());
        Callback::from(move |(key, field, copy_it): (String, String, bool)| {
            if busy.is_some() {
                return;
            }
            busy.set(Some(field.clone()));
            error.set(None);
            notice.set(None);
            let (shown, busy, error, notice, info, token) = (
                shown.clone(),
                busy.clone(),
                error.clone(),
                notice.clone(),
                info.clone(),
                token.clone(),
            );
            wasm_bindgen_futures::spawn_local(async move {
                let r = async {
                    let out = webauthn::evaluate(&info).await?;
                    let res = api::reveal(&token, &key, &field, out, field == "totp").await?;
                    if copy_it {
                        copy(&res.value).await?;
                        Ok(None)
                    } else {
                        Ok(Some(res))
                    }
                }
                .await;
                busy.set(None);
                match r {
                    Ok(Some(res)) => {
                        let mut m = (*shown).clone();
                        m.insert(field, (res.value, res.valid_secs));
                        shown.set(m);
                    }
                    Ok(None) => notice.set(Some(format!("{} copied.", field_label(&field)))),
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    let hide = {
        let shown = shown.clone();
        Callback::from(move |field: String| {
            let mut m = (*shown).clone();
            m.remove(&field);
            shown.set(m);
        })
    };

    let save = {
        let (vault, select, error, notice) =
            (vault.clone(), select.clone(), error.clone(), notice.clone());
        let token = props.token.clone();
        Callback::from(move |(ops, next): (Vec<EditOp>, Sel)| {
            let (vault, select, error, notice, token) = (
                vault.clone(),
                select.clone(),
                error.clone(),
                notice.clone(),
                token.clone(),
            );
            wasm_bindgen_futures::spawn_local(async move {
                match api::edit(&token, ops).await {
                    Ok(res) => {
                        vault.set(res.vault);
                        select.emit(next);
                        notice.set(Some(res.message));
                    }
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    let q = query.to_lowercase();
    let items: Vec<&SecretSummary> = vault
        .secrets
        .iter()
        .filter(|s| {
            q.is_empty()
                || s.key.to_lowercase().contains(&q)
                || s.url
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.username
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.labels.iter().any(|l| l.to_lowercase().contains(&q))
        })
        .collect();

    let row = |s: &&SecretSummary| {
        let active = matches!(&*sel, Sel::Item(k) | Sel::Edit(k) if *k == s.key);
        let onclick = {
            let (select, key) = (select.clone(), s.key.clone());
            Callback::from(move |_: MouseEvent| select.emit(Sel::Item(key.clone())))
        };
        let sub = s
            .username
            .clone()
            .or_else(|| s.url.clone())
            .unwrap_or_else(|| kind_label(kind_of(s)).to_owned());
        html! {
            <button class={classes!("vault-row", active.then_some("active"))} {onclick}>
                <span class="kind">{ kind_label(kind_of(s)) }</span>
                <strong>{ &s.key }</strong>
                <small class="muted">{ sub }</small>
            </button>
        }
    };
    let site = props.popup.site.as_deref();
    let (here, rest): (Vec<&SecretSummary>, Vec<&SecretSummary>) =
        items.into_iter().partition(|s| on_site(site, s));
    let list = match site {
        None => html! { <>{ for rest.iter().map(&row) }</> },
        Some(host) => html! { <>
            <div class="vault-group">{ "This site" }<span>{ host }</span></div>
            if here.is_empty() { <p class="vault-empty muted">{ "Nothing saved for this site." }</p> }
            { for here.iter().map(&row) }
            if !rest.is_empty() { <div class="vault-group">{ "All items" }</div> }
            { for rest.iter().map(&row) }
        </> },
    };

    let oninput = {
        let query = query.clone();
        Callback::from(move |e: InputEvent| query.set(input_value(&e)))
    };
    let onkeydown = {
        let query = query.clone();
        Callback::from(move |e: KeyboardEvent| {
            if e.key() == "Escape" && !query.is_empty() {
                e.prevent_default();
                e.stop_propagation();
                query.set(String::new());
            }
        })
    };
    let copy_plain = {
        let (error, notice) = (error.clone(), notice.clone());
        Callback::from(move |(label, value): (String, String)| {
            let (error, notice) = (error.clone(), notice.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match copy(&value).await {
                    Ok(()) => notice.set(Some(format!("{label} copied."))),
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };
    let popup = props.popup.on;
    let onnew = {
        let select = select.clone();
        Callback::from(move |_: MouseEvent| select.emit(Sel::New))
    };

    let find = |k: &str| vault.secrets.iter().find(|s| s.key == k).cloned();
    let detail = match &*sel {
        Sel::None => html! {
            <p class="muted">{ if popup { "Choose an item." } else { "Choose an item or create a new one." } }</p>
        },
        Sel::New => {
            let taken: Vec<String> = vault.secrets.iter().map(|s| s.key.clone()).collect();
            html! {
                <ItemForm existing={None::<SecretSummary>} {taken} on_save={save.clone()}
                    on_cancel={select.reform(|_| Sel::None)} />
            }
        }
        Sel::Edit(k) => match find(k) {
            Some(s) => html! {
                <ItemForm existing={Some(s)} on_save={save.clone()}
                    on_cancel={ { let k = k.clone(); select.reform(move |_| Sel::Item(k.clone())) } } />
            },
            None => html! {},
        },
        Sel::Item(k) => match find(k) {
            Some(s) => html! {
                <ItemDetail item={s} shown={(*shown).clone()} busy={(*busy).clone()}
                    reveal={reveal.clone()} hide={hide.clone()} {popup} copy_plain={copy_plain.clone()}
                    on_edit={ { let k = k.clone(); select.reform(move |_| Sel::Edit(k.clone())) } }
                    on_delete={ { let (save, k) = (save.clone(), k.clone());
                        Callback::from(move |_| save.emit((vec![EditOp::Delete { key: k.clone() }], Sel::None))) } } />
            },
            None => html! {},
        },
    };

    html! {
        <div class={classes!("vault-app", popup.then_some("popup"))}>
            <aside class="vault-side">
                <div class="vault-head">
                    <button class="vault-back" title="All sources" onclick={Callback::from(|_: MouseEvent| all_sources())}>{ "‹" }</button>
                    <strong>{ &vault.name }</strong>
                    if !popup { <button class="primary small" onclick={onnew}>{ "New" }</button> }
                </div>
                <input class="vault-search" type="search" placeholder="Search" value={(*query).clone()}
                    {oninput} {onkeydown} autofocus={popup} />
                <div class="vault-items">{ list }</div>
            </aside>
            <section class="vault-detail">
                if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
                if let Some(n) = &*notice { <p class="notice">{ n }</p> }
                { detail }
            </section>
        </div>
    }
}

#[derive(Properties, PartialEq)]
struct DetailProps {
    item: SecretSummary,
    shown: BTreeMap<String, (String, Option<u64>)>,
    busy: Option<String>,
    reveal: Callback<(String, String, bool)>,
    hide: Callback<String>,
    on_edit: Callback<()>,
    on_delete: Callback<()>,
    popup: bool,
    copy_plain: Callback<(String, String)>,
}

#[function_component(ItemDetail)]
fn item_detail(p: &DetailProps) -> Html {
    let s = &p.item;
    let confirm_delete = use_state(|| false);
    let plain = |label: &str, value: Option<&String>, copyable: bool| match value {
        Some(v) if !v.is_empty() => {
            let onclick = {
                let (c, label, v) = (p.copy_plain.clone(), label.to_owned(), v.clone());
                Callback::from(move |_: MouseEvent| c.emit((label.clone(), v.clone())))
            };
            html! {
                <div class="vf">
                    <span class="muted">{ label }</span>
                    <span class="vf-value">{ v }</span>
                    <span class="vf-actions">
                        if copyable {
                            <button class="icon-btn" title="Copy" aria-label={format!("Copy {label}")} {onclick}>{ icon("copy") }</button>
                        }
                    </span>
                </div>
            }
        }
        _ => html! {},
    };
    let fields = s.fields.iter().map(|f| {
        let waiting = p.busy.as_deref() == Some(f.as_str());
        let value = p.shown.get(f);
        let show = {
            let (r, k, f) = (p.reveal.clone(), s.key.clone(), f.clone());
            Callback::from(move |_: MouseEvent| r.emit((k.clone(), f.clone(), false)))
        };
        let copy_it = {
            let (r, k, f) = (p.reveal.clone(), s.key.clone(), f.clone());
            Callback::from(move |_: MouseEvent| r.emit((k.clone(), f.clone(), true)))
        };
        let hide = {
            let (h, f) = (p.hide.clone(), f.clone());
            Callback::from(move |_: MouseEvent| h.emit(f.clone()))
        };
        let label = field_label(f);
        html! {
            <div class="vf">
                <span class="muted">{ label.clone() }</span>
                <span class={classes!("vf-value", "secret", value.is_none().then_some("masked"))}>
                    { match value {
                        Some((v, Some(secs))) => format!("{v} · {secs}s"),
                        Some((v, None)) => v.clone(),
                        None if waiting => "Waiting for passkey…".into(),
                        None => "••••••••".into(),
                    } }
                </span>
                <span class="vf-actions">
                    if value.is_some() {
                        <button class="icon-btn" title="Hide" aria-label={format!("Hide {label}")} onclick={hide}>{ icon("eye-off") }</button>
                    } else {
                        <button class="icon-btn" title={if f == "totp" { "Show code" } else { "Show" }}
                            aria-label={format!("Show {label}")} onclick={show} disabled={p.busy.is_some()}>
                            { icon("eye") }
                        </button>
                    }
                    <button class="icon-btn" title="Copy" aria-label={format!("Copy {label}")}
                        onclick={copy_it} disabled={p.busy.is_some()}>{ icon("copy") }</button>
                </span>
            </div>
        }
    });
    let ondelete = {
        let (c, d) = (confirm_delete.clone(), p.on_delete.clone());
        Callback::from(move |_: MouseEvent| {
            if *c {
                d.emit(());
            } else {
                c.set(true);
            }
        })
    };
    html! {
        <div class="vault-item">
            <div class="vault-title">
                <div>
                    <span class="kind">{ kind_label(kind_of(s)) }</span>
                    <h2>{ &s.key }</h2>
                </div>
                if !p.popup {
                    <span class="actions">
                        <button class="btn" onclick={p.on_edit.reform(|_| ())}>{ "Edit" }</button>
                        <button class="btn danger" onclick={ondelete}>
                            { if *confirm_delete { "Really delete" } else { "Delete" } }
                        </button>
                    </span>
                }
            </div>
            { plain("Username", s.username.as_ref(), true) }
            { plain("URL", s.url.as_ref(), false) }
            { plain("Description", s.description.as_ref(), false) }
            if !s.labels.is_empty() { { plain("Labels", Some(&s.labels.join(", ")), false) } }
            { for fields }
            <p class="hint muted">
                { match s.agents.as_deref() {
                    Some("use") => "Agents may use this item while the vault is unlocked.",
                    Some("fill") => "The browser may fill this item into its site while the vault is unlocked; agents never see it.",
                    _ => "Agents cannot read this item; it is only shown here.",
                } }
            </p>
        </div>
    }
}

#[derive(Properties, PartialEq)]
struct FormProps {
    existing: Option<SecretSummary>,
    /// A new item's prefilled metadata (popup `?save`); the password stays empty.
    #[prop_or_default]
    draft: Option<SecretSummary>,
    /// Keys a new item may not take: saving one would change that item.
    #[prop_or_default]
    taken: Vec<String>,
    /// The choice of vault for a new item, where one is still open.
    #[prop_or_default]
    target: Html,
    /// Why saving failed, shown next to the button.
    #[prop_or_default]
    failed: Option<String>,
    #[prop_or_default]
    saving: bool,
    on_save: Callback<(Vec<EditOp>, Sel)>,
    on_cancel: Callback<()>,
}

#[function_component(ItemForm)]
fn item_form(p: &FormProps) -> Html {
    let is_new = p.existing.is_none();
    let from_offer = is_new && p.draft.is_some();
    let ex = p
        .existing
        .clone()
        .or_else(|| p.draft.clone())
        .unwrap_or_default();
    let kind = use_state(|| {
        if is_new {
            "login".to_owned()
        } else {
            kind_of(&ex).to_owned()
        }
    });
    let name = use_state(|| ex.key.clone());
    let url = use_state(|| ex.url.clone().unwrap_or_default());
    let user = use_state(|| ex.username.clone().unwrap_or_default());
    let desc = use_state(|| ex.description.clone().unwrap_or_default());
    let labels = use_state(|| ex.labels.join(", "));
    let values = use_state(BTreeMap::<String, String>::new);
    let removed = use_state(Vec::<String>::new);
    let gen_len = use_state(|| 24usize);
    let gen_symbols = use_state(|| true);
    let error = use_state(|| None::<String>);
    // `autofocus` does not apply to an element added after the page loaded.
    let pw = use_node_ref();
    {
        let pw = pw.clone();
        use_effect_with(from_offer, move |&on| {
            if let Some(i) = pw.cast::<web_sys::HtmlInputElement>().filter(|_| on) {
                let _ = i.focus();
            }
        });
    }

    let text = |state: &UseStateHandle<String>| {
        let state = state.clone();
        Callback::from(move |e: InputEvent| state.set(input_value(&e)))
    };

    // Existing fields of another type stay editable, so nothing is lost.
    let mut fields: Vec<String> = kind_fields(&kind).iter().map(|f| (*f).to_owned()).collect();
    for f in &ex.fields {
        if !fields.contains(f) {
            fields.push(f.clone());
        }
    }
    let mut field_rows: Vec<(String, Html)> = fields.iter().map(|f| {
        let stored = ex.fields.contains(f);
        let gone = removed.contains(f);
        let value = values.get(f).cloned().unwrap_or_default();
        let oninput = {
            let (values, f) = (values.clone(), f.clone());
            Callback::from(move |e: InputEvent| {
                let mut m = (*values).clone();
                m.insert(f.clone(), input_value(&e));
                values.set(m);
            })
        };
        let toggle = {
            let (removed, f) = (removed.clone(), f.clone());
            Callback::from(move |_: MouseEvent| {
                let mut r = (*removed).clone();
                if let Some(i) = r.iter().position(|x| *x == f) {
                    r.remove(i);
                } else {
                    r.push(f.clone());
                }
                removed.set(r);
            })
        };
        let generate_it = {
            let (values, f, len, sym) = (values.clone(), f.clone(), *gen_len, *gen_symbols);
            Callback::from(move |_: MouseEvent| {
                let mut m = (*values).clone();
                m.insert(f.clone(), generate(len, sym));
                values.set(m);
            })
        };
        let placeholder = if stored { "unchanged" } else { "" };
        let is_password = f == "password" || f == "value";
        let row = html! {
            <label class="field">
                <span>{ field_label(f) }</span>
                if gone {
                    <small class="muted">{ "Will be removed." }</small>
                } else if f == "note" {
                    <textarea rows="4" {placeholder} value={value.clone()} {oninput} />
                } else {
                    <input type="text" autocomplete="off" spellcheck="false" {placeholder}
                        class={classes!(is_password.then_some("mono"))} value={value.clone()} {oninput}
                        ref={if f == "password" { pw.clone() } else { NodeRef::default() }} />
                }
                <span class="vf-actions">
                    if is_password && !gone && !from_offer {
                        <button type="button" class="btn ghost" onclick={generate_it}>{ "Generate" }</button>
                    }
                    if stored {
                        <button type="button" class="btn ghost" onclick={toggle}>
                            { if gone { "Keep" } else { "Remove" } }
                        </button>
                    }
                </span>
            </label>
        };
        (f.clone(), row)
    }).collect();

    let onsubmit = {
        let (kind, name, url, user, desc, labels, values, removed, error) = (
            kind.clone(),
            name.clone(),
            url.clone(),
            user.clone(),
            desc.clone(),
            labels.clone(),
            values.clone(),
            removed.clone(),
            error.clone(),
        );
        let (on_save, ex, taken, saving) =
            (p.on_save.clone(), ex.clone(), p.taken.clone(), p.saving);
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            if saving {
                return;
            }
            let key = name.trim().to_owned();
            if key.is_empty() {
                error.set(Some("The item needs a name.".into()));
                return;
            }
            if is_new && taken.contains(&key) {
                error.set(Some(format!("An item named {key} exists already.")));
                return;
            }
            let plain = matches!(kind.as_str(), "login" | "totp");
            let mut ops = Vec::new();
            if !is_new && key != ex.key {
                ops.push(EditOp::Rename {
                    from: ex.key.clone(),
                    to: key.clone(),
                });
            }
            ops.push(EditOp::Meta {
                key: key.clone(),
                kind: Some((*kind).clone()),
                description: Some(desc.trim().to_owned()),
                url: plain.then(|| url.trim().to_owned()),
                username: plain.then(|| user.trim().to_owned()),
                labels: Some(
                    labels
                        .split(',')
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect(),
                ),
            });
            for (f, v) in values.iter() {
                if !v.is_empty() && !removed.contains(f) {
                    ops.push(EditOp::Field {
                        key: key.clone(),
                        field: f.clone(),
                        value: Some(v.clone()),
                    });
                }
            }
            for f in removed.iter() {
                ops.push(EditOp::Field {
                    key: key.clone(),
                    field: f.clone(),
                    value: None,
                });
            }
            error.set(None);
            on_save.emit((ops, Sel::Item(key)));
        })
    };

    let kinds = KINDS.iter().map(|(k, label, _)| {
        let onclick = {
            let kind = kind.clone();
            Callback::from(move |_: MouseEvent| kind.set((*k).to_owned()))
        };
        html! {
            <button type="button" class={classes!("chip", (*kind == *k).then_some("active"))} {onclick}>{ *label }</button>
        }
    });
    let has_plain = matches!(kind.as_str(), "login" | "totp");
    let onlen = {
        let gen_len = gen_len.clone();
        Callback::from(move |e: InputEvent| {
            if let Ok(n) = input_value(&e).parse::<usize>() {
                gen_len.set(n.clamp(8, 128));
            }
        })
    };
    let onsym = {
        let gen_symbols = gen_symbols.clone();
        Callback::from(move |_: MouseEvent| gen_symbols.set(!*gen_symbols))
    };

    let name_row = html! {
        <label class="field">
            <span>{ "Name" }</span>
            <input type="text" spellcheck="false" placeholder="e.g. web/github" value={(*name).clone()} oninput={text(&name)} />
        </label>
    };
    let url_row = html! {
        <label class="field">
            <span>{ "URL" }</span>
            <input type="text" spellcheck="false" value={(*url).clone()} oninput={text(&url)} />
        </label>
    };
    let user_row = html! {
        <label class="field">
            <span>{ "Username" }</span>
            <input type="text" spellcheck="false" autocomplete="off" value={(*user).clone()} oninput={text(&user)} />
        </label>
    };
    let about_rows = html! {
        <>
            <label class="field">
                <span>{ "Description" }</span>
                <input type="text" value={(*desc).clone()} oninput={text(&desc)} />
            </label>
            <label class="field">
                <span>{ "Labels" }</span>
                <input type="text" placeholder="comma separated" value={(*labels).clone()} oninput={text(&labels)} />
            </label>
        </>
    };
    // The offer asks for the one thing it does not know, the password, and
    // keeps what a sign-in rarely needs folded away.
    let body = if from_offer {
        let password = field_rows
            .iter()
            .position(|(f, _)| f == "password")
            .map(|i| field_rows.remove(i).1);
        html! {
            <>
                <p class="hint muted">{ "Enter the password you just signed in with. This page hands it straight to agentpass." }</p>
                { user_row }
                { for password }
                { p.target.clone() }
                { name_row }
                { url_row }
                <details class="more">
                    <summary>{ "More fields" }</summary>
                    { for field_rows.into_iter().map(|(_, row)| row) }
                    { about_rows }
                </details>
            </>
        }
    } else {
        html! {
            <>
                { p.target.clone() }
                <div class="chips">{ for kinds }</div>
                { name_row }
                if has_plain {
                    { url_row }
                    { user_row }
                }
                { for field_rows.into_iter().map(|(_, row)| row) }
                <div class="gen">
                    <span class="muted">{ "Generator" }</span>
                    <input type="number" min="8" max="128" value={gen_len.to_string()} oninput={onlen} />
                    <label class="check"><input type="checkbox" checked={*gen_symbols} onclick={onsym} />{ "Symbols" }</label>
                </div>
                { about_rows }
            </>
        }
    };

    html! {
        <form class="vault-form" {onsubmit}>
            <h2>{ if from_offer { "Save login" } else if is_new { "New item" } else { "Edit item" } }</h2>
            { body }
            if let Some(e) = (*error).as_ref().or(p.failed.as_ref()) { <p class="error" role="alert">{ e }</p> }
            <div class="actions">
                <button type="submit" class="primary small" disabled={p.saving}>{ "Save" }</button>
                <button type="button" class="btn ghost" onclick={p.on_cancel.reform(|_| ())}>{ "Cancel" }</button>
            </div>
            <p class="hint muted">{ "Name, URL, username, description and labels are stored in plain text; all other fields are encrypted." }</p>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(url: &str, user: &str) -> SecretSummary {
        SecretSummary {
            key: format!("{url}-{user}"),
            url: Some(url.into()),
            username: Some(user.into()),
            ..SecretSummary::default()
        }
    }

    fn vault(source: &str, secrets: Vec<SecretSummary>) -> KnownVault {
        KnownVault {
            name: "Traum Ventures".into(),
            source: source.into(),
            kind: "git".into(),
            path: format!("/v/{source}.toml"),
            secret_count: secrets.len(),
            secrets,
        }
    }

    #[test]
    fn suggests_the_vault_with_this_login_then_the_site_then_the_last_then_the_first() {
        let list = vec![
            vault("private", vec![secret("https://shop.de", "me")]),
            vault(
                "company",
                vec![
                    secret("https://login.shop.de", "boss"),
                    secret("https://shop.de", "ops"),
                ],
            ),
        ];
        let site = Some("shop.de");
        // Both have the site; the user decides: private has `me`.
        assert_eq!(suggest_vault(&list, site, Some("me"), None).0, 0);
        // A user nobody has: the vault with more logins for the site.
        let (i, why) = suggest_vault(&list, site, Some("new"), None);
        assert_eq!((i, why), (1, Some("Has other logins for this site.")));
        // A site nobody has: where the last save went, else the first.
        let (i, why) = suggest_vault(&list, Some("other.de"), None, Some("/v/company.toml"));
        assert_eq!((i, why), (1, Some("Where you saved last.")));
        assert_eq!(
            suggest_vault(&list, Some("other.de"), None, None),
            (0, None)
        );
        assert_eq!(
            suggest_vault(&list, Some("other.de"), None, Some("/gone")),
            (0, None)
        );
    }

    #[test]
    fn finds_the_saved_login_in_any_vault_and_drafts_a_name_free_in_all() {
        let mut taken = secret("https://other.de", "x");
        taken.key = "shop.de".into();
        let list = vec![
            vault("private", vec![taken]),
            vault("company", vec![secret("https://login.shop.de", "boss")]),
        ];
        let offer = |user: Option<&str>| Popup {
            on: true,
            save: true,
            site: Some("shop.de".into()),
            origin: Some("https://shop.de".into()),
            user: user.map(Into::into),
        };
        let (v, key) = saved_login(&list, &offer(Some("boss"))).unwrap();
        assert_eq!(
            (vault_label(v), key),
            ("company", "https://login.shop.de-boss")
        );
        assert!(saved_login(&list, &offer(Some("me"))).is_none());
        assert!(saved_login(&list, &offer(None)).is_none());
        assert_eq!(offer(None).draft(&list).unwrap().key, "shop.de-2");
    }

    #[test]
    fn labels_by_source_where_vault_names_repeat() {
        assert_eq!(vault_label(&vault("kajo", vec![])), "kajo");
        let mut v = vault("", vec![]);
        v.name = "old".into();
        assert_eq!(vault_label(&v), "old");
    }
}
