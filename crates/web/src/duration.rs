//! The unlock-duration picker: a fixed set of tiers, no open-ended unlock.

use agentpass_protocol::{snap_unlock_duration, UNLOCK_DURATIONS_SECS};
use yew::prelude::*;

/// Initial selection from the agent's suggestion (1 hour without one).
pub fn initial(suggestion: Option<u64>) -> u64 {
    suggestion.map_or(3600, snap_unlock_duration)
}

pub fn describe(secs: u64) -> String {
    let plural = |n: u64, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    if secs.is_multiple_of(3600) {
        plural(secs / 3600, "hour")
    } else {
        plural(secs.div_ceil(60), "minute")
    }
}

fn label(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        format!("{} h", secs / 3600)
    } else {
        format!("{} min", secs.div_ceil(60))
    }
}

#[derive(Properties, PartialEq)]
pub struct PickerProps {
    pub value: u64,
    pub onchange: Callback<u64>,
}

#[function_component(DurationPicker)]
pub fn duration_picker(props: &PickerProps) -> Html {
    html! {
        <div class="durations" role="radiogroup">
            { for UNLOCK_DURATIONS_SECS.iter().map(|&secs| {
                let cb = props.onchange.clone();
                let selected = props.value == secs;
                html! {
                    <label class={classes!("chip", selected.then_some("selected"))} title={describe(secs)}>
                        <input type="radio" name="duration" checked={selected}
                            onchange={Callback::from(move |_: Event| cb.emit(secs))} />
                        { label(secs) }
                    </label>
                }
            }) }
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestions_map_to_tiers() {
        assert_eq!(initial(None), 3600);
        assert_eq!(initial(Some(900)), 900);
        assert_eq!(initial(Some(2 * 3600)), 8 * 3600);
        assert_eq!(initial(Some(30 * 86400)), 72 * 3600);
        assert_eq!(describe(900), "15 minutes");
        assert_eq!(describe(72 * 3600), "72 hours");
        assert_eq!(label(900), "15 min");
        assert_eq!(label(48 * 3600), "48 h");
    }
}
