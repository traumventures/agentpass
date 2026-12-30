//! agentpass web UI: passkey registration (setup / enroll), unlocking, the
//! secrets editor and secret requests.
//!
//! The one-time flow token arrives in the URL fragment, is removed from the
//! address bar immediately and is sent to the daemon in a header.

mod api;
mod duration;
mod editor;
mod tree;
mod vault;
mod webauthn;

use agentpass_protocol::{
    ConfirmInfo, FlowCompletion, FlowInfo, RegisterInfo, UnlockInfo, VaultSummary,
};
use yew::prelude::*;

use duration::DurationPicker;
use webauthn::Authenticator;

fn brand(sub: &str) -> Html {
    html! {
        <header class="brand">
            <span class="mark">{ vault::icon("lock") }</span>
            <b>{ "agentpass" }</b>
            <span class="brand-sub">{ sub }</span>
        </header>
    }
}

#[derive(Clone, PartialEq)]
enum Phase {
    Loading,
    Ready(Box<FlowInfo>),
    Done(String),
    Fatal(String),
}

/// The flow token: from the URL fragment (then removed from the address
/// bar), or from this history entry's state after a reload or when the user
/// goes back or forward. The state belongs to one history entry, so several
/// links opened one after another in the same tab each keep their own token.
fn take_token() -> Option<String> {
    let window = web_sys::window()?;
    let path = window.location().pathname().unwrap_or_default()
        + &window.location().search().unwrap_or_default();
    let history = window.history().ok();
    let hash = window.location().hash().ok().unwrap_or_default();
    let fresh = hash.trim_start_matches('#').to_owned();
    if !fresh.is_empty() {
        if let Some(h) = &history {
            let _ =
                h.replace_state_with_url(&wasm_bindgen::JsValue::from_str(&fresh), "", Some(&path));
        }
        return Some(fresh);
    }
    history
        .and_then(|h| h.state().ok())
        .and_then(|s| s.as_string())
        .filter(|t| !t.is_empty())
}

#[function_component(App)]
fn app() -> Html {
    let token = use_state(take_token);
    let phase = use_state(|| Phase::Loading);

    {
        let phase = phase.clone();
        let token = (*token).clone();
        use_effect_with((), move |_| match token {
            None => phase.set(Phase::Fatal(
                "This page needs the full link printed by agentpass (including the part after #)."
                    .into(),
            )),
            Some(token) => wasm_bindgen_futures::spawn_local(async move {
                match api::flow_info(&token).await {
                    Ok(info) => phase.set(Phase::Ready(Box::new(info))),
                    Err(e) => phase.set(Phase::Fatal(e)),
                }
            }),
        });
    }

    let on_done = {
        let phase = phase.clone();
        Callback::from(move |msg: String| phase.set(Phase::Done(msg)))
    };
    let token = (*token).clone().unwrap_or_default();

    let body = match &*phase {
        Phase::Loading => html! { <p class="muted">{ "Loading…" }</p> },
        Phase::Fatal(msg) => html! {
            <>
                <h1>{ "Link not usable" }</h1>
                <p class="error">{ msg }</p>
                <p class="muted">{ "Ask your agent to run the command again for a fresh link." }</p>
            </>
        },
        Phase::Done(msg) => html! {
            <div class="done">
                <div class="check" aria-hidden="true">{ "✓" }</div>
                <h1>{ "All set" }</h1>
                <p>{ msg }</p>
                <p class="muted">{ "You can close this tab and return to your agent." }</p>
            </div>
        },
        Phase::Ready(flow) => match &**flow {
            FlowInfo::Setup(info) => html! {
                <Register info={info.clone()} token={token.clone()} on_done={on_done.clone()} setup=true />
            },
            FlowInfo::Enroll(info) => html! {
                <Register info={info.clone()} token={token.clone()} on_done={on_done.clone()} setup=false />
            },
            FlowInfo::Edit(info) => html! {
                <editor::Editor info={info.clone()} token={token.clone()} on_done={on_done.clone()} />
            },
            FlowInfo::Request(info) => html! {
                <editor::RequestView info={info.clone()} token={token.clone()} on_done={on_done.clone()} />
            },
            FlowInfo::Unlock(info) => html! {
                <Unlock info={info.clone()} token={token.clone()} on_done={on_done.clone()} />
            },
            FlowInfo::Confirm(info) => html! {
                <Confirm info={info.clone()} token={token.clone()} on_done={on_done.clone()} />
            },
        },
    };

    let wide = matches!(&*phase, Phase::Ready(f) if matches!(**f, FlowInfo::Edit(_)));
    html! {
        <main class={classes!(wide.then_some("wide"))}>
            { brand("localhost") }
            <section class="card">{ body }</section>
            <footer class="muted">
                { "served by your local agentpass daemon · secrets never leave this machine" }
            </footer>
        </main>
    }
}

#[derive(Properties, PartialEq)]
pub struct VaultCardProps {
    pub vault: VaultSummary,
    /// Also draw the read-only secrets tree.
    #[prop_or(true)]
    pub tree: bool,
}

#[function_component(VaultCard)]
pub fn vault_card(props: &VaultCardProps) -> Html {
    let v = &props.vault;
    html! {
        <>
        <dl class="vault">
            <dt>{ "Vault" }</dt><dd><strong>{ &v.name }</strong></dd>
            <dt>{ "File" }</dt><dd><code>{ &v.path }</code></dd>
        </dl>
        if props.tree && !v.vault_id.is_empty() {
            <tree::SecretsTree secrets={v.secrets.clone()} />
        }
        </>
    }
}

#[derive(Properties, PartialEq)]
struct RegisterProps {
    info: RegisterInfo,
    token: String,
    on_done: Callback<String>,
    setup: bool,
}

#[function_component(Register)]
fn register(props: &RegisterProps) -> Html {
    let label = use_state(|| props.info.suggested_label.clone());
    let kind = use_state(|| Authenticator::SecurityKey);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let choice = |value: Authenticator, icon: &str, title: &str, sub: &str| {
        let selected = *kind == value;
        let onchange = {
            let kind = kind.clone();
            Callback::from(move |_: Event| kind.set(value))
        };
        html! {
            <label class={classes!("choice", selected.then_some("selected"))}>
                <input type="radio" name="authenticator" checked={selected} {onchange} />
                <span class="choice-icon">{ vault::icon(icon) }</span>
                <span class="choice-text"><strong>{ title }</strong><span>{ sub }</span></span>
            </label>
        }
    };

    let oninput = {
        let label = label.clone();
        Callback::from(move |e: InputEvent| {
            let input: web_sys::HtmlInputElement = e.target_unchecked_into();
            label.set(input.value());
        })
    };

    let onsubmit = {
        let (label, busy, error) = (label.clone(), busy.clone(), error.clone());
        let kind = *kind;
        let info = props.info.clone();
        let token = props.token.clone();
        let on_done = props.on_done.clone();
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            if *busy {
                return;
            }
            busy.set(true);
            error.set(None);
            let (label, busy, error) = ((*label).clone(), busy.clone(), error.clone());
            let (info, token, on_done) = (info.clone(), token.clone(), on_done.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let result = async {
                    let cred = webauthn::register(&info, kind).await?;
                    api::complete(
                        &token,
                        &FlowCompletion::Registered {
                            credential_id: cred.credential_id,
                            prf_output: cred.prf_output,
                            label,
                        },
                    )
                    .await
                }
                .await;
                busy.set(false);
                match result {
                    Ok(msg) => on_done.emit(msg),
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    let security_key = *kind == Authenticator::SecurityKey;
    let (title, intro) = if props.setup {
        (
            "Create your vault",
            "Choose what unlocks this vault. Only its PRF secret is used: \
             it decrypts the vault key, so nothing secret is stored unencrypted.",
        )
    } else {
        (
            "Add a passkey",
            "Register another security key or passkey that can unlock this vault, \
             for example a backup key.",
        )
    };
    let button = match (props.setup, security_key) {
        (true, true) => "Create vault with security key",
        (true, false) => "Create vault with passkey",
        (false, true) => "Add security key",
        (false, false) => "Add passkey",
    };
    let waiting = if security_key {
        "Touch your security key…"
    } else {
        "Waiting for passkey…"
    };

    html! {
        <form {onsubmit}>
            <h1>{ title }</h1>
            <p>{ intro }</p>
            <VaultCard vault={props.info.vault.clone()} />
            <fieldset>
                <legend>{ "Unlock with" }</legend>
                <div class="choices" role="radiogroup">
                    { choice(Authenticator::SecurityKey, "key", "Security key",
                        "YubiKey or another FIDO2 key, over USB or NFC") }
                    { choice(Authenticator::Passkey, "fingerprint", "Passkey",
                        "iCloud Keychain, a password manager or your phone") }
                </div>
                if security_key {
                    <small class="muted">
                        { "If a password manager such as Proton Pass or 1Password opens its own window, \
                           close it with ×: the browser then asks for your security key." }
                    </small>
                }
            </fieldset>
            <label class="field">
                <span>{ "Label" }</span>
                <input type="text" maxlength="64" value={(*label).clone()} {oninput} />
                <small class="muted">{ "Helps you tell them apart, e.g. “YubiKey 5C” or “iCloud”." }</small>
            </label>
            if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
            <button type="submit" class="primary" disabled={*busy}>
                { if *busy { waiting } else { button } }
            </button>
            <p class="hint muted">
                { "It needs the WebAuthn PRF extension (current security keys, iCloud Keychain, 1Password, Bitwarden and others have it). You may be asked twice." }
            </p>
        </form>
    }
}

#[derive(Properties, PartialEq)]
struct UnlockProps {
    info: UnlockInfo,
    token: String,
    on_done: Callback<String>,
}

#[function_component(Unlock)]
fn unlock(props: &UnlockProps) -> Html {
    let choice = use_state(|| duration::initial(props.info.suggested_duration_secs));
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let onchange = {
        let choice = choice.clone();
        Callback::from(move |c: u64| choice.set(c))
    };

    let onsubmit = {
        let (busy, error) = (busy.clone(), error.clone());
        let info = props.info.clone();
        let token = props.token.clone();
        let on_done = props.on_done.clone();
        let duration_secs = *choice;
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            if *busy {
                return;
            }
            busy.set(true);
            error.set(None);
            let (busy, error) = (busy.clone(), error.clone());
            let (info, token, on_done) = (info.clone(), token.clone(), on_done.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let result = async {
                    let out = webauthn::evaluate(&info).await?;
                    api::complete(
                        &token,
                        &FlowCompletion::Unlocked {
                            credential_id: out.credential_id,
                            prf_output: out.prf_output,
                            duration_secs,
                        },
                    )
                    .await
                }
                .await;
                busy.set(false);
                match result {
                    Ok(msg) => on_done.emit(msg),
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    html! {
        <form {onsubmit}>
            <h1>{ "Unlock vault" }</h1>
            <p>{ "An agent asked to use the secrets in this vault. Choose how long it stays unlocked, then confirm with your passkey." }</p>
            <VaultCard vault={props.info.vault.clone()} />
            <fieldset>
                <legend>{ "Keep unlocked for" }</legend>
                <DurationPicker value={*choice} {onchange} />
                <small class="muted">{ "Locks again on its own." }</small>
            </fieldset>
            if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
            <button type="submit" class="primary" disabled={*busy}>
                { if *busy { "Waiting for passkey…" } else { "Unlock with passkey" } }
            </button>
            <p class="hint muted">
                { "While unlocked, programs running as your user can read these secrets through agentpass. Run " }
                <code>{ "agentpass lock" }</code>
                { " to lock early. It locks on its own when the time is up; sleep, logout and reboot lock it too." }
            </p>
        </form>
    }
}

#[derive(Properties, PartialEq)]
struct ConfirmProps {
    info: ConfirmInfo,
    token: String,
    on_done: Callback<String>,
}

#[function_component(Confirm)]
fn confirm(props: &ConfirmProps) -> Html {
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let send = {
        let (busy, error) = (busy.clone(), error.clone());
        let info = props.info.clone();
        let token = props.token.clone();
        let on_done = props.on_done.clone();
        move |approve: bool| {
            if *busy {
                return;
            }
            busy.set(true);
            error.set(None);
            let (busy, error) = (busy.clone(), error.clone());
            let (info, token, on_done) = (info.clone(), token.clone(), on_done.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let result = async {
                    let completion = if approve {
                        let out = webauthn::evaluate(&info).await?;
                        FlowCompletion::Confirmed {
                            credential_id: out.credential_id,
                            prf_output: out.prf_output,
                        }
                    } else {
                        FlowCompletion::Declined
                    };
                    api::complete(&token, &completion).await
                }
                .await;
                busy.set(false);
                match result {
                    Ok(msg) => on_done.emit(msg),
                    Err(e) if !approve => on_done.emit(e),
                    Err(e) => error.set(Some(e)),
                }
            });
        }
    };
    let onsubmit = {
        let send = send.clone();
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            send(true);
        })
    };
    let ondecline = Callback::from(move |_: MouseEvent| send(false));

    html! {
        <form {onsubmit}>
            <h1>{ "Confirm" }</h1>
            <p><b>{ &props.info.action }</b></p>
            if let Some(d) = &props.info.detail { <p class="detail">{ d }</p> }
            <VaultCard vault={props.info.vault.clone()} />
            if let Some(e) = &*error { <p class="error" role="alert">{ e }</p> }
            <button type="submit" class="primary" disabled={*busy}>
                { if *busy { "Waiting for passkey…" } else { "Confirm with passkey" } }
            </button>
            <button type="button" class="secondary" onclick={ondecline} disabled={*busy}>{ "Decline" }</button>
            <p class="hint muted">
                { "Agents can start this request but cannot confirm it: only a passkey of this vault can. Decline if you did not expect it." }
            </p>
        </form>
    }
}

/// The password manager page; it starts its own editor session when opened
/// without a link.
#[function_component(VaultRoot)]
fn vault_root() -> Html {
    let token = use_state(take_token);
    let popup = use_state(vault::Popup::from_location);
    let on = popup.on;
    use_effect_with((), move |_| {
        if on {
            // Esc anywhere leaves the popup (the search field keeps it while it has text).
            let on_key = wasm_bindgen::closure::Closure::<dyn Fn(web_sys::KeyboardEvent)>::new(
                |e: web_sys::KeyboardEvent| {
                    if e.key() == "Escape" && !e.default_prevented() {
                        vault::Popup::close();
                    }
                },
            );
            if let Some(w) = web_sys::window() {
                let _ = w.add_event_listener_with_callback(
                    "keydown",
                    wasm_bindgen::JsCast::unchecked_ref(on_key.as_ref()),
                );
            }
            on_key.forget();
            if let Some(root) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.document_element())
            {
                root.set_class_name("popup");
            }
        }
    });
    if on {
        return html! {
            <main class="vault-main popup">
                <button class="popup-close" title="Close (Esc)" aria-label="Close"
                    onclick={Callback::from(|_: MouseEvent| vault::Popup::close())}>{ "×" }</button>
                <vault::VaultPage token={(*token).clone()} popup={(*popup).clone()} />
            </main>
        };
    }
    html! {
        <main class="vault-main">
            { brand("vault") }
            <section class="card">
                <vault::VaultPage token={(*token).clone()} popup={(*popup).clone()} />
            </section>
            <footer class="muted">
                { "served by your local agentpass daemon · values are decrypted only there, one passkey touch at a time" }
            </footer>
        </main>
    }
}

fn main() {
    // A new link in the same tab only changes the fragment, and going back
    // or forward between such entries stays in this document: start over.
    if let Some(window) = web_sys::window() {
        let reload = wasm_bindgen::closure::Closure::<dyn Fn()>::new(|| {
            if let Some(w) = web_sys::window() {
                let _ = w.location().reload();
            }
        });
        window.set_onhashchange(Some(wasm_bindgen::JsCast::unchecked_ref(reload.as_ref())));
        window.set_onpopstate(Some(wasm_bindgen::JsCast::unchecked_ref(reload.as_ref())));
        reload.forget();
    }
    let path = web_sys::window()
        .and_then(|w| w.location().pathname().ok())
        .unwrap_or_default();
    if path == "/vault" {
        yew::Renderer::<VaultRoot>::new().render();
    } else {
        yew::Renderer::<App>::new().render();
    }
}
