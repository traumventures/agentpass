//! Applying editor changes to a vault, all or nothing.
//!
//! Ops are applied in three phases regardless of their order: deletes, then
//! renames (all sources are taken out before any target is written, so
//! swaps and folder moves work), then puts. Renames move the sealed fields
//! as they are (they are bound to the item id, not its name); version 1
//! values, bound to the name, are resealed as version 2 fields.

use std::collections::{BTreeMap, HashSet};

use zeroize::Zeroize;

use super::Fail;
use crate::crypto::{self, PrivateKey};
use crate::vault::{self, AgentAccess, Item, ItemMeta, ItemType, MetaCheck, Vault};
use agentpass_protocol::EditOp;

fn invalid(msg: String) -> Fail {
    Fail::invalid(msg)
}

fn check_name(key: &str) -> Result<(), Fail> {
    vault::validate_key_name(key).map_err(|e| invalid(e.to_string()))
}

fn clean_description(d: String) -> Option<String> {
    let d: String = d.chars().filter(|c| !c.is_control()).take(200).collect();
    let d = d.trim();
    (!d.is_empty()).then(|| d.to_owned())
}

/// Applies `ops` to `v.file` (not saved). Returns the number of ops.
pub fn apply(v: &mut Vault, key: &PrivateKey, mut ops: Vec<EditOp>) -> Result<usize, Fail> {
    let result = apply_inner(v, key, &ops);
    wipe(&mut ops);
    result
}

fn wipe(ops: &mut [EditOp]) {
    for op in ops {
        match op {
            EditOp::Put {
                value: Some(value), ..
            }
            | EditOp::Field {
                value: Some(value), ..
            } => value.zeroize(),
            _ => {}
        }
    }
}

/// Adds the one new item `ops` describe (not saved) and returns its name.
/// Works without the vault's key, so it takes only what cannot touch an
/// existing item: `Meta` and `Field` with a value, all for the same key.
pub fn create(v: &mut Vault, mut ops: Vec<EditOp>) -> Result<String, Fail> {
    let result = create_inner(v, &ops);
    wipe(&mut ops);
    result
}

fn create_inner(v: &mut Vault, ops: &[EditOp]) -> Result<String, Fail> {
    let mut name: Option<&str> = None;
    let mut meta = ItemMeta::default();
    let mut values = Vec::new();
    for op in ops {
        let key = match op {
            EditOp::Meta {
                key,
                kind,
                description,
                url,
                username,
                labels,
            } => {
                meta = ItemMeta {
                    kind: kind
                        .as_deref()
                        .map(str::parse::<ItemType>)
                        .transpose()
                        .map_err(|e| invalid(format!("{key}: {e:#}")))?,
                    description: description.clone(),
                    url: url.clone(),
                    username: username.clone(),
                    labels: labels.clone(),
                    agents: None,
                };
                key
            }
            EditOp::Field {
                key,
                field,
                value: Some(value),
            } => {
                values.push((field.as_str(), value.as_bytes()));
                key
            }
            _ => {
                return Err(invalid(
                    "only a new item can be saved without a passkey".into(),
                ))
            }
        };
        if name.is_some_and(|n| n != key) {
            return Err(invalid("save one new item at a time".into()));
        }
        name = Some(key);
    }
    let name = name.ok_or_else(|| invalid("nothing to save".into()))?;
    v.create_item(name, meta, &values)
        .map_err(|e| invalid(format!("{e:#}")))?;
    Ok(name.to_owned())
}

fn apply_inner(v: &mut Vault, key: &PrivateKey, ops: &[EditOp]) -> Result<usize, Fail> {
    if ops.is_empty() {
        return Err(invalid("nothing to save".into()));
    }
    let public = v.public_key()?;
    if key.public_key() != public {
        return Err(Fail::internal(
            "the unlocked key does not belong to this vault",
        ));
    }
    let id = v.id().to_owned();
    let trust = v.trusts_declared(key);
    let mut work: BTreeMap<String, Item> = v.file.secrets.clone();

    for op in ops {
        if let EditOp::Delete { key: k } = op {
            work.remove(k)
                .ok_or_else(|| invalid(format!("cannot delete {k}: no such secret")))?;
        }
    }

    let mut moved = Vec::new();
    let mut sources = HashSet::new();
    for op in ops {
        if let EditOp::Rename { from, to } = op {
            check_name(to)?;
            if !sources.insert(from.clone()) {
                return Err(invalid(format!("{from} is renamed twice")));
            }
            let mut item = work
                .remove(from)
                .ok_or_else(|| invalid(format!("cannot rename {from}: no such secret")))?;
            // v2 fields are bound to the item id and move as they are; v1
            // values are bound to the name and get resealed.
            upgrade_item(&mut item, from, key, &public, &id, trust)?;
            moved.push((to.clone(), item));
        }
    }
    for (to, item) in moved {
        if work.contains_key(&to) {
            return Err(invalid(format!("cannot rename to {to}: it already exists")));
        }
        work.insert(to, item);
    }

    for op in ops {
        if let EditOp::Put {
            key: k,
            value,
            description,
        } = op
        {
            check_name(k)?;
            let exists = work.contains_key(k);
            let item = work
                .entry(k.clone())
                .or_insert_with(|| Item::new(ItemType::Secret));
            if let Some(d) = description {
                item.description = clean_description(d.clone());
            }
            match value {
                Some(val) if val.is_empty() => {
                    return Err(invalid(format!("{k}: the value is empty")))
                }
                Some(val) => {
                    upgrade_item(item, k, key, &public, &id, trust)?;
                    // A new value gets the access agents already have, not
                    // the declaration: that one could have been opened in
                    // the file.
                    let access = vault::effective_access(key, &public, &id, k, item)
                        .map_err(|e| Fail::internal(format!("{k}: {e}")))?;
                    let field = item.primary_field();
                    let sealed = crypto::seal_field(
                        &public,
                        &id,
                        &item.id,
                        field,
                        access.as_str(),
                        val.as_bytes(),
                    )?;
                    item.fields.insert(field.to_owned(), sealed);
                }
                None if !exists => return Err(invalid(format!("{k}: a new secret needs a value"))),
                None => {}
            }
        }
    }

    let original = std::mem::replace(&mut v.file.secrets, work);
    if let Err(e) = apply_details(v, key, ops, &original, trust) {
        v.file.secrets = original;
        return Err(e);
    }
    v.settle(key)
        .map_err(|e| Fail::internal(format!("{e:#}")))?;
    Ok(ops.len())
}

/// Meta and field ops, in their order, on the vault after the puts. Every
/// item they touch is resealed with the access agents had to it before (a
/// new one: [`ItemType::new_item_agents`]) and signed: the editor never changes what
/// agents may read, and an unsigned change of URL or user would close it.
fn apply_details(
    v: &mut Vault,
    key: &PrivateKey,
    ops: &[EditOp],
    original: &BTreeMap<String, Item>,
    trust: bool,
) -> Result<(), Fail> {
    let fail = |k: &str, e: anyhow::Error| invalid(format!("{k}: {e:#}"));
    let mut touched: BTreeMap<String, Option<AgentAccess>> = BTreeMap::new();
    // A renamed item is not new: it keeps the access it had.
    let is_new = |k: &str| {
        !original.contains_key(k)
            && !ops
                .iter()
                .any(|op| matches!(op, EditOp::Rename { to, .. } if to == k))
    };
    for op in ops {
        let k = match op {
            EditOp::Meta { key: k, .. } | EditOp::Field { key: k, .. } => k,
            _ => continue,
        };
        check_name(k)?;
        if !touched.contains_key(k) {
            let access = match v.file.secrets.get(k) {
                None => None,
                Some(_) if is_new(k) => None,
                Some(_) => match v.item_status(key, k).map_err(|e| fail(k, e))? {
                    MetaCheck::Valid => Some(v.effective_access(key, k).map_err(|e| fail(k, e))?),
                    MetaCheck::Missing if trust => {
                        Some(v.effective_access(key, k).map_err(|e| fail(k, e))?)
                    }
                    _ => {
                        return Err(invalid(format!(
                            "{k} is unverified: check it with `agentpass verify` first"
                        )))
                    }
                },
            };
            touched.insert(k.clone(), access);
        }
        match op {
            EditOp::Meta {
                kind,
                description,
                url,
                username,
                labels,
                ..
            } => {
                let kind = kind
                    .as_deref()
                    .map(str::parse::<ItemType>)
                    .transpose()
                    .map_err(|e| fail(k, e))?;
                let meta = ItemMeta {
                    kind,
                    description: description.clone(),
                    url: url.clone(),
                    username: username.clone(),
                    labels: labels.clone(),
                    agents: None,
                };
                v.set_meta(k, meta).map_err(|e| fail(k, e))?;
            }
            EditOp::Field {
                field,
                value: Some(val),
                ..
            } => {
                if val.is_empty() {
                    return Err(invalid(format!("{k}.{field}: the value is empty")));
                }
                v.set_field(k, field, val.as_bytes())
                    .map_err(|e| fail(k, e))?;
            }
            EditOp::Field {
                field, value: None, ..
            } => {
                v.file
                    .secrets
                    .get_mut(k)
                    .and_then(|item| item.fields.remove(field))
                    .ok_or_else(|| invalid(format!("{k} has no field {field:?}")))?;
            }
            _ => {}
        }
    }
    for (k, access) in touched {
        let item = v
            .file
            .secrets
            .get(&k)
            .ok_or_else(|| invalid(format!("{k}: no such secret")))?;
        if item.fields.is_empty() {
            return Err(invalid(format!("{k}: an item needs at least one field")));
        }
        let access = access.unwrap_or_else(|| item.new_item_agents(&k));
        v.reseal_item(key, &k, access)
            .map_err(|e| Fail::internal(format!("{k}: {e:#}")))?;
    }
    Ok(())
}

/// Gives `item` an id and reseals its version 1 values (bound to the name)
/// as `ap3:` fields: with the declared access in a vault that was never
/// signed (like [`Vault::upgrade`]), else closed until [`Vault::settle`].
fn upgrade_item(
    item: &mut Item,
    name: &str,
    key: &PrivateKey,
    public: &[u8; crypto::KEY_LEN],
    vault_id: &str,
    trust: bool,
) -> Result<(), Fail> {
    if item.id.is_empty() {
        item.id = vault::new_item_id();
    }
    let access = if trust {
        item.agent_access()
    } else {
        AgentAccess::None
    }
    .as_str();
    for (field, sealed) in item.fields.iter_mut() {
        if crypto::is_v1_value(sealed) {
            let plain = crypto::open_value(key, public, vault_id, name, sealed)
                .map_err(|e| Fail::internal(format!("{name}: {e}")))?;
            *sealed =
                crypto::seal_field(public, vault_id, &item.id, field, access, plain.as_slice())?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultFile;

    fn vault() -> (tempfile::TempDir, Vault, PrivateKey) {
        let dir = tempfile::tempdir().unwrap();
        let key = PrivateKey::generate().unwrap();
        let file = VaultFile::new("V".into(), "t".into(), &key);
        let path = dir.path().join("secrets.agentpass.toml");
        vault::write_atomic(&path, &file).unwrap();
        let mut v = Vault::load(&path).unwrap();
        for (k, val) in [
            ("A", "a"),
            ("prod/DB", "p"),
            ("prod/aws/K", "k"),
            ("test/DB", "t"),
        ] {
            v.set_secret(k, val.as_bytes(), Some(format!("desc {k}")))
                .unwrap();
        }
        (dir, v, key)
    }

    fn get(v: &Vault, key: &PrivateKey, k: &str) -> String {
        let field = v.file.secrets[k].primary_field();
        let p = v.open_field(key, k, field).unwrap();
        String::from_utf8(p.value.as_slice().to_vec()).unwrap()
    }

    #[test]
    fn renaming_version_1_values_reseals_them() {
        let (_d, mut v, key) = vault();
        let public = v.public_key().unwrap();
        let old = crypto::seal_value(&public, v.id(), "OLD", b"legacy").unwrap();
        let mut item = Item::new(ItemType::Secret);
        item.fields.insert("value".into(), old);
        v.file.secrets.insert("OLD".into(), item);
        assert_eq!(get(&v, &key, "OLD"), "legacy");
        let ops = vec![EditOp::Rename {
            from: "OLD".into(),
            to: "NEW".into(),
        }];
        apply(&mut v, &key, ops).unwrap();
        assert_eq!(get(&v, &key, "NEW"), "legacy");
        assert!(!crypto::is_v1_value(&v.file.secrets["NEW"].fields["value"]));
    }

    fn put(k: &str, val: Option<&str>, d: Option<&str>) -> EditOp {
        EditOp::Put {
            key: k.into(),
            value: val.map(Into::into),
            description: d.map(Into::into),
        }
    }

    #[test]
    fn rename_folder_moves_and_reencrypts() {
        let (_d, mut v, key) = vault();
        let ops = vec![
            EditOp::Rename {
                from: "prod/DB".into(),
                to: "production/DB".into(),
            },
            EditOp::Rename {
                from: "prod/aws/K".into(),
                to: "production/aws/K".into(),
            },
        ];
        assert_eq!(apply(&mut v, &key, ops).unwrap(), 2);
        assert_eq!(get(&v, &key, "production/DB"), "p");
        assert_eq!(get(&v, &key, "production/aws/K"), "k");
        assert_eq!(
            v.file.secrets["production/DB"].description.as_deref(),
            Some("desc prod/DB")
        );
        assert!(!v.file.secrets.contains_key("prod/DB"));
    }

    #[test]
    fn swap_works_and_conflicts_fail_atomically() {
        let (_d, mut v, key) = vault();
        let swap = vec![
            EditOp::Rename {
                from: "prod/DB".into(),
                to: "test/DB".into(),
            },
            EditOp::Rename {
                from: "test/DB".into(),
                to: "prod/DB".into(),
            },
        ];
        apply(&mut v, &key, swap).unwrap();
        assert_eq!(get(&v, &key, "prod/DB"), "t");
        assert_eq!(get(&v, &key, "test/DB"), "p");

        let before = v.file.secrets.clone();
        let bad = vec![
            EditOp::Delete { key: "A".into() },
            EditOp::Rename {
                from: "prod/DB".into(),
                to: "test/DB".into(),
            },
        ];
        assert!(apply(&mut v, &key, bad).is_err());
        assert_eq!(v.file.secrets, before, "nothing applied on error");
    }

    #[test]
    fn put_add_override_describe_and_delete_folder() {
        let (_d, mut v, key) = vault();
        let ops = vec![
            put("new/X", Some("x"), Some("new one")),
            put("A", Some("a2"), None),
            put("test/DB", None, Some("")),
            EditOp::Delete {
                key: "prod/DB".into(),
            },
            EditOp::Delete {
                key: "prod/aws/K".into(),
            },
        ];
        apply(&mut v, &key, ops).unwrap();
        assert_eq!(get(&v, &key, "new/X"), "x");
        assert_eq!(get(&v, &key, "A"), "a2");
        assert_eq!(v.file.secrets["A"].description.as_deref(), Some("desc A"));
        assert_eq!(v.file.secrets["test/DB"].description, None);
        assert_eq!(get(&v, &key, "test/DB"), "t");
        assert!(v.file.secrets.keys().all(|k| !k.starts_with("prod/")));
    }

    #[test]
    fn invalid_ops_are_rejected() {
        let (_d, mut v, key) = vault();
        assert!(apply(&mut v, &key, vec![]).is_err());
        assert!(apply(&mut v, &key, vec![put("NEW", None, None)]).is_err());
        assert!(apply(&mut v, &key, vec![put("bad//x", Some("v"), None)]).is_err());
        assert!(apply(&mut v, &key, vec![put("A", Some(""), None)]).is_err());
        assert!(apply(&mut v, &key, vec![EditOp::Delete { key: "NOPE".into() }]).is_err());
        let wrong = PrivateKey::generate().unwrap();
        let r = vec![EditOp::Rename {
            from: "A".into(),
            to: "B".into(),
        }];
        assert!(apply(&mut v, &wrong, r).is_err());
    }

    fn meta(k: &str, kind: Option<&str>, url: Option<&str>) -> EditOp {
        EditOp::Meta {
            key: k.into(),
            kind: kind.map(Into::into),
            description: None,
            url: url.map(Into::into),
            username: None,
            labels: None,
        }
    }

    fn field(k: &str, f: &str, val: Option<&str>) -> EditOp {
        EditOp::Field {
            key: k.into(),
            field: f.into(),
            value: val.map(Into::into),
        }
    }

    #[test]
    fn typed_items_are_created_and_signed() {
        let (_d, mut v, key) = vault();
        v.settle(&key).unwrap();
        let ops = vec![
            meta("web/GitHub", Some("login"), Some("https://github.com")),
            field("web/GitHub", "password", Some("pw")),
            field("web/GitHub", "totp", Some("GEZDGNBV")),
            meta("cards/Visa", Some("card"), None),
            field("cards/Visa", "number", Some("4111")),
        ];
        apply(&mut v, &key, ops).unwrap();
        let gh = &v.file.secrets["web/GitHub"];
        assert_eq!(gh.kind, ItemType::Login);
        assert_eq!(gh.url.as_deref(), Some("https://github.com"));
        assert_eq!(get(&v, &key, "web/GitHub"), "pw");
        for k in ["web/GitHub", "cards/Visa"] {
            assert_eq!(v.item_status(&key, k).unwrap(), MetaCheck::Valid, "{k}");
        }
        assert_eq!(
            v.effective_access(&key, "web/GitHub").unwrap(),
            AgentAccess::Fill
        );
        assert_eq!(
            v.effective_access(&key, "cards/Visa").unwrap(),
            AgentAccess::None
        );
    }

    #[test]
    fn new_logins_are_fill_only_and_banks_closed_but_a_rename_keeps_the_access() {
        let (_d, mut v, key) = vault();
        let ops = vec![
            put("web/Forum", Some("x"), None),
            meta("web/Forum", Some("login"), Some("https://forum.example")),
            field("web/Forum", "password", Some("pw")),
            meta("web/Money", Some("login"), Some("https://www.paypal.com")),
            field("web/Money", "password", Some("pw")),
            meta("web/Router", Some("login"), None),
            field("web/Router", "password", Some("pw")),
            EditOp::Rename {
                from: "A".into(),
                to: "web/A".into(),
            },
            meta("web/A", Some("login"), Some("https://a.example")),
        ];
        apply(&mut v, &key, ops).unwrap();
        for (k, want) in [
            ("web/Forum", AgentAccess::Fill),
            ("web/Money", AgentAccess::None),
            ("web/Router", AgentAccess::None),
            ("web/A", AgentAccess::Use),
        ] {
            assert_eq!(v.item_status(&key, k).unwrap(), MetaCheck::Valid, "{k}");
            assert_eq!(v.effective_access(&key, k).unwrap(), want, "{k}");
        }
    }

    #[test]
    fn changing_metadata_keeps_access_and_signature() {
        let (_d, mut v, key) = vault();
        v.settle(&key).unwrap();
        v.reseal_item(&key, "A", AgentAccess::None).unwrap();
        let ops = vec![
            meta("A", Some("login"), Some("https://a.example")),
            field("A", "password", Some("new")),
            field("A", "value", None),
        ];
        apply(&mut v, &key, ops).unwrap();
        let a = &v.file.secrets["A"];
        assert_eq!(a.kind, ItemType::Login);
        assert!(!a.fields.contains_key("value"));
        assert_eq!(get(&v, &key, "A"), "new");
        assert_eq!(v.item_status(&key, "A").unwrap(), MetaCheck::Valid);
        assert_eq!(v.effective_access(&key, "A").unwrap(), AgentAccess::None);
    }

    #[test]
    fn invalid_detail_ops_change_nothing() {
        let (_d, mut v, key) = vault();
        v.settle(&key).unwrap();
        let before = v.file.secrets.clone();
        for ops in [
            vec![meta("A", Some("bank"), None)],
            vec![field("A", "value", None)],
            vec![field("A", "nope", None)],
            vec![field("A", "bad field", Some("x"))],
            vec![meta("NEW", Some("note"), None)],
            vec![put("A", Some("a2"), None), field("A", "x", Some(""))],
        ] {
            assert!(apply(&mut v, &key, ops).is_err());
            assert_eq!(v.file.secrets, before);
        }
    }
}
