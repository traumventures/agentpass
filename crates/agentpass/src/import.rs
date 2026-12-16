//! Reads the CSV exports of other password managers (Bitwarden, 1Password,
//! Chrome, KeePass/KeePassXC, Proton Pass) into items, and plans what an import adds to a
//! vault: names that pass [`vault::validate_key_name`], no duplicates of what
//! is already there or earlier in the file.
//!
//! Columns are found by their header, not their position: the exports differ
//! between versions of each manager.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use crate::vault::{self, Item, ItemType};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Source {
    Bitwarden,
    #[value(name = "1password")]
    OnePassword,
    Chrome,
    Keepass,
    Proton,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Bitwarden => "Bitwarden",
            Source::OnePassword => "1Password",
            Source::Chrome => "Chrome",
            Source::Keepass => "KeePass",
            Source::Proton => "Proton Pass",
        }
    }
}

/// One row of an export.
pub struct Entry {
    /// Position among the rows [`parse`] returned (1-based): what a sort file
    /// refers to.
    pub row: usize,
    /// `folder/name`, valid as a vault key (before collisions are resolved).
    pub key: String,
    pub kind: ItemType,
    pub url: Option<String>,
    pub username: Option<String>,
    pub labels: Vec<String>,
    /// Field name and value, in the order they are stored.
    pub fields: Vec<(&'static str, Zeroizing<String>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Name,
    Url,
    Username,
    Email,
    Password,
    Totp,
    Notes,
    Folder,
    Type,
    Tags,
    Extra,
    Number,
    Cvc,
    Expiry,
    Cardholder,
}

/// Header names (lowercase, `_` read as a space) of every column we use.
const COLUMNS: &[(Col, &[&str])] = &[
    (Col::Name, &["name", "title", "account"]),
    (
        Col::Url,
        &[
            "url",
            "login uri",
            "web site",
            "website",
            "urls",
            "login url",
        ],
    ),
    (
        Col::Username,
        &[
            "username",
            "login username",
            "login name",
            "user name",
            "user",
        ],
    ),
    (Col::Email, &["email", "e-mail"]),
    (Col::Password, &["password", "login password"]),
    (
        Col::Totp,
        &["totp", "login totp", "otpauth", "one-time password", "otp"],
    ),
    (Col::Notes, &["notes", "note", "comments", "comment"]),
    // Proton Pass names the vault a row comes from.
    (Col::Folder, &["folder", "group", "vault"]),
    (Col::Type, &["type"]),
    (Col::Tags, &["tags"]),
    (Col::Extra, &["fields"]),
    (
        Col::Number,
        &["number", "card number", "cardnumber", "ccnum"],
    ),
    (
        Col::Cvc,
        &["cvc", "cvv", "verification number", "security code"],
    ),
    (
        Col::Expiry,
        &[
            "expiry",
            "expiry date",
            "expiration",
            "expiration date",
            "expires",
        ],
    ),
    (
        Col::Cardholder,
        &[
            "cardholder",
            "cardholder name",
            "name on card",
            "card holder",
        ],
    ),
];

/// Parses an export. Rows without anything to store are left out.
pub fn parse(source: Source, input: impl Read) -> Result<Vec<Entry>> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(input);
    let headers = reader.headers().context("reading the CSV header")?.clone();
    let mut columns: Vec<Option<Col>> = Vec::new();
    for h in headers.iter() {
        let h = h
            .trim_start_matches('\u{feff}')
            .trim()
            .to_lowercase()
            .replace('_', " ");
        let col = COLUMNS
            .iter()
            .find(|(_, names)| names.contains(&h.as_str()))
            .map(|(c, _)| *c);
        columns.push(col.filter(|c| !columns.contains(&Some(*c))));
    }
    let has = |c: Col| columns.contains(&Some(c));
    if !has(Col::Password) && !has(Col::Notes) && !has(Col::Number) {
        bail!(
            "this does not look like a {} CSV export: no password, notes or card number column \
             (found: {})",
            source.label(),
            headers.iter().collect::<Vec<_>>().join(", ")
        );
    }
    let mut out = Vec::new();
    for (i, row) in reader.records().enumerate() {
        let row = row.with_context(|| format!("reading row {}", i + 2))?;
        let mut cell: BTreeMap<u8, Zeroizing<String>> = BTreeMap::new();
        for (value, col) in row.iter().zip(&columns) {
            let value = value.trim();
            if let (Some(col), false) = (col, value.is_empty()) {
                cell.insert(*col as u8, Zeroizing::new(value.to_owned()));
            }
        }
        let get = |c: Col| cell.get(&(c as u8)).map(|v| v.as_str());
        if let Some(mut entry) = entry(source, &get) {
            entry.row = out.len() + 1;
            out.push(entry);
        }
    }
    Ok(out)
}

fn entry<'a>(source: Source, get: &dyn Fn(Col) -> Option<&'a str>) -> Option<Entry> {
    let url = get(Col::Url).map(|u| {
        // 1Password and Bitwarden list several URLs; the first is the login page.
        u.split([',', '\n']).next().unwrap_or(u).trim().to_owned()
    });
    // Proton Pass has both; the email is the login where the user name is empty.
    let username = get(Col::Username)
        .or_else(|| get(Col::Email))
        .map(str::to_owned);
    let mut notes = get(Col::Notes).map(str::to_owned).unwrap_or_default();
    if let Some(extra) = get(Col::Extra) {
        // Bitwarden's custom fields, one `name: value` per line.
        if !notes.is_empty() {
            notes.push_str("\n\n");
        }
        notes.push_str(extra);
    }
    let notes = Zeroizing::new(notes);
    let declared = get(Col::Type).map(str::to_lowercase);
    // Identities and Proton's email aliases hold nothing to log in with; SSH
    // keys do not fit an item's fields.
    if matches!(
        declared.as_deref(),
        Some("identity" | "ssh key" | "sshkey" | "alias")
    ) {
        return None;
    }
    let kind = if get(Col::Number).is_some()
        || matches!(
            declared.as_deref(),
            Some("card" | "creditcard" | "credit card")
        ) {
        ItemType::Card
    } else if matches!(
        declared.as_deref(),
        Some("note" | "securenote" | "secure note")
    ) || (get(Col::Password).is_none()
        && get(Col::Totp).is_none()
        && username.is_none()
        && url.is_none())
    {
        ItemType::Note
    } else {
        ItemType::Login
    };
    let field = |name: &'static str, c: Col| get(c).map(|v| (name, Zeroizing::new(v.to_owned())));
    let mut fields: Vec<_> = match kind {
        ItemType::Card => [
            field("number", Col::Number),
            field("cvc", Col::Cvc),
            field("expiry", Col::Expiry),
            field("cardholder", Col::Cardholder),
        ]
        .into_iter()
        .flatten()
        .collect(),
        ItemType::Note => Vec::new(),
        _ => [field("password", Col::Password), field("totp", Col::Totp)]
            .into_iter()
            .flatten()
            .collect(),
    };
    if !notes.is_empty() {
        fields.push(("note", notes));
    }
    if fields.is_empty() && url.is_none() && username.is_none() {
        return None;
    }
    let name = get(Col::Name)
        .map(str::to_owned)
        .or_else(|| url.as_deref().map(|u| host(u).to_owned()))
        .unwrap_or_default();
    let mut folder: Vec<String> = get(Col::Folder)
        .map(|f| {
            f.split(['/', '\\'])
                .map(segment)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    // KeePass puts every group under the database's root group.
    if source == Source::Keepass && !folder.is_empty() {
        folder.remove(0);
    }
    let labels = get(Col::Tags)
        .map(|t| {
            t.split([',', ';'])
                .map(|t| {
                    t.trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(64)
                        .collect::<String>()
                })
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Some(Entry {
        row: 0,
        key: key_for(&folder, &name),
        kind,
        url: url.map(|u| u.chars().take(2048).collect()),
        username: username.map(|u| u.chars().take(256).collect()),
        labels,
        fields,
    })
}

/// A name or folder as a key segment: letters, digits, `_`, `.`, `-`.
fn segment(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().chars() {
        match c {
            'ä' => out.push_str("ae"),
            'ö' => out.push_str("oe"),
            'ü' => out.push_str("ue"),
            'Ä' => out.push_str("Ae"),
            'Ö' => out.push_str("Oe"),
            'Ü' => out.push_str("Ue"),
            'ß' => out.push_str("ss"),
            c if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') => out.push(c),
            c => {
                let plain = deunicode_char(c);
                if plain.is_empty() {
                    out.push('-');
                } else {
                    out.push_str(plain);
                }
            }
        }
    }
    let mut collapsed = String::new();
    for c in out.chars() {
        if c == '-' && collapsed.ends_with('-') {
            continue;
        }
        collapsed.push(c);
    }
    collapsed
        .trim_start_matches(['.', '-'])
        .trim_end_matches('-')
        .chars()
        .take(60)
        .collect()
}

/// Latin letters with accents as their base letter; anything else is a
/// separator.
fn deunicode_char(c: char) -> &'static str {
    match c {
        'à' | 'á' | 'â' | 'ã' | 'å' => "a",
        'À' | 'Á' | 'Â' | 'Ã' | 'Å' => "A",
        'ç' => "c",
        'Ç' => "C",
        'è' | 'é' | 'ê' | 'ë' => "e",
        'È' | 'É' | 'Ê' | 'Ë' => "E",
        'ì' | 'í' | 'î' | 'ï' => "i",
        'Ì' | 'Í' | 'Î' | 'Ï' => "I",
        'ñ' => "n",
        'Ñ' => "N",
        'ò' | 'ó' | 'ô' | 'õ' | 'ø' => "o",
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ø' => "O",
        'ù' | 'ú' | 'û' => "u",
        'Ù' | 'Ú' | 'Û' => "U",
        'ý' | 'ÿ' => "y",
        '@' => "-at-",
        '&' | '+' => "-and-",
        _ => "",
    }
}

fn key_for(folder: &[String], name: &str) -> String {
    let mut name = segment(name);
    if name.is_empty() {
        name = "item".to_owned();
    }
    let prefix: String = folder.iter().map(|f| format!("{f}/")).collect();
    // Leave room for a `-NN` suffix on collisions.
    let room = 124usize.saturating_sub(prefix.len()).max(8);
    let name: String = name.chars().take(room).collect();
    let name = name.trim_end_matches(['-', '.']);
    if prefix.len() + name.len() > 124 {
        // A very deep folder: keep the name, drop the folders.
        return name.to_owned();
    }
    format!("{prefix}{name}")
}

/// `https://www.Example.com/login/` and `example.com/login` are the same site.
fn normalize_url(url: &str) -> String {
    let u = url.trim().to_lowercase();
    let u = u.split_once("://").map_or(u.as_str(), |(_, rest)| rest);
    let u = u.strip_prefix("www.").unwrap_or(u);
    let u = u.split(['?', '#']).next().unwrap_or(u);
    u.trim_end_matches('/').to_owned()
}

fn host(url: &str) -> &str {
    let u = url.split_once("://").map_or(url, |(_, rest)| rest);
    let u = u.split(['/', '?', '#']).next().unwrap_or(u);
    u.strip_prefix("www.").unwrap_or(u)
}

/// What an import adds.
pub struct Plan {
    pub new: Vec<Entry>,
    /// Rows left out, with the key of the item they duplicate.
    pub duplicates: Vec<(Entry, String)>,
}

/// Logins are the same if URL and user name match; notes and cards if their
/// name and type match (their values stay sealed, so a vault item is not
/// compared by content). Within the file, rows that are equal in everything
/// are imported once. New names that are taken get `-2`, `-3`, ….
pub fn plan(secrets: &BTreeMap<String, Item>, entries: Vec<Entry>) -> Plan {
    let identity = |kind: ItemType, key: &str, url: Option<&str>, user: Option<&str>| match (
        kind, url, user,
    ) {
        (ItemType::Login, u, n) if u.is_some() || n.is_some() => format!(
            "login\n{}\n{}",
            u.map(normalize_url).unwrap_or_default(),
            n.unwrap_or_default().to_lowercase()
        ),
        _ => format!("{}\n{key}", kind.as_str()),
    };
    let mut known: BTreeMap<String, String> = secrets
        .iter()
        .map(|(k, i)| {
            (
                identity(i.kind, k, i.url.as_deref(), i.username.as_deref()),
                k.clone(),
            )
        })
        .collect();
    let mut taken: HashSet<String> = secrets.keys().cloned().collect();
    let mut seen_rows: HashSet<Vec<u8>> = HashSet::new();
    let mut plan = Plan {
        new: Vec::new(),
        duplicates: Vec::new(),
    };
    for mut e in entries {
        let id = identity(e.kind, &e.key, e.url.as_deref(), e.username.as_deref());
        if let Some(existing) = known.get(&id) {
            // Logins: the same site and account. A note or card of the same
            // name in the file is a duplicate only if it is equal.
            let same_row = seen_rows.contains(&fingerprint(&e));
            if e.kind == ItemType::Login || same_row || !plan.new.iter().any(|n| &n.key == existing)
            {
                let existing = existing.clone();
                plan.duplicates.push((e, existing));
                continue;
            }
        }
        seen_rows.insert(fingerprint(&e));
        let base = e.key.clone();
        let mut n = 2;
        while taken.contains(&e.key) {
            e.key = format!("{base}-{n}");
            n += 1;
        }
        taken.insert(e.key.clone());
        known.entry(id).or_insert_with(|| e.key.clone());
        plan.new.push(e);
    }
    plan
}

fn fingerprint(e: &Entry) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(e.kind.as_str());
    for part in [
        e.key.as_str(),
        e.url.as_deref().unwrap_or(""),
        e.username.as_deref().unwrap_or(""),
    ] {
        h.update([0]);
        h.update(part);
    }
    for (name, value) in &e.fields {
        h.update([1]);
        h.update(name);
        h.update([0]);
        h.update(value.as_bytes());
    }
    h.finalize().to_vec()
}

/// What an agent may see of a row to sort it: no field value (password,
/// TOTP seed, note, card number) and not even which fields there are.
#[derive(serde::Serialize)]
pub struct RowMeta<'a> {
    pub id: usize,
    pub key: &'a str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<&'a str>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub labels: &'a [String],
}

pub fn metadata(entries: &[Entry]) -> Vec<RowMeta<'_>> {
    entries
        .iter()
        .map(|e| RowMeta {
            id: e.row,
            key: &e.key,
            kind: e.kind.as_str(),
            url: e.url.as_deref(),
            host: e.url.as_deref().map(host).filter(|h| !h.is_empty()),
            username: e.username.as_deref(),
            labels: &e.labels,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    #[serde(alias = "geschäftlich", alias = "geschaeftlich")]
    Business,
    #[serde(alias = "privat")]
    Private,
    #[serde(alias = "unsicher")]
    Unsure,
}

impl Class {
    pub fn label(self) -> &'static str {
        match self {
            Class::Business => "business",
            Class::Private => "private",
            Class::Unsure => "unsure",
        }
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct SortItem {
    pub id: usize,
    /// The row's key from the metadata; checked so a sort file of another
    /// export cannot pick the wrong rows.
    #[serde(default)]
    pub key: Option<String>,
    pub class: Class,
    #[serde(default)]
    pub reason: String,
}

/// A sort file (an agent's proposal): `{"items": [{"id", "key", "class",
/// "reason"}]}` or the bare list.
pub fn read_sort(text: &str, entries: &[Entry]) -> Result<BTreeMap<usize, SortItem>> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum File {
        Wrapped { items: Vec<SortItem> },
        List(Vec<SortItem>),
    }
    let items = match serde_json::from_str::<File>(text).context("reading the sort file")? {
        File::Wrapped { items } | File::List(items) => items,
    };
    let mut out = BTreeMap::new();
    for item in items {
        let Some(e) = entries.iter().find(|e| e.row == item.id) else {
            bail!(
                "the sort file names row {} which this export does not have",
                item.id
            );
        };
        if let Some(key) = item.key.as_deref().filter(|k| *k != e.key) {
            bail!(
                "the sort file is for another export: row {} is {:?} here, {key:?} there",
                item.id,
                e.key
            );
        }
        out.insert(item.id, item);
    }
    Ok(out)
}

/// Checks a planned key once more before anything is written.
pub fn check(plan: &Plan) -> Result<()> {
    for e in &plan.new {
        vault::validate_key_name(&e.key)
            .with_context(|| format!("import produced an invalid name {:?}", e.key))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(e: &Entry) -> Vec<(&str, &str)> {
        e.fields.iter().map(|(n, v)| (*n, v.as_str())).collect()
    }

    #[test]
    fn bitwarden_logins_and_notes() {
        let csv = "\u{feff}folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
            Banking,1,login,Sparkasse Köln,PIN im Safe,,0,https://www.sparkasse.de/login,leo,s3cret,JBSWY3DPEHPK3PXP\n\
            ,,note,WLAN Büro,\"SSID kajo\npw: abc\",,0,,,,\n\
            ,,login,GitHub,,\"recovery: 1234\",0,\"https://github.com/login,https://github.com\",leo@example.com,gh-pass,\n\
            ,,identity,Leonard,,,0,,,,\n";
        let entries = parse(Source::Bitwarden, csv.as_bytes()).unwrap();
        assert_eq!(entries.len(), 3);
        let bank = &entries[0];
        assert_eq!(bank.key, "Banking/Sparkasse-Koeln");
        assert_eq!(bank.kind, ItemType::Login);
        assert_eq!(bank.url.as_deref(), Some("https://www.sparkasse.de/login"));
        assert_eq!(
            fields(bank),
            [
                ("password", "s3cret"),
                ("totp", "JBSWY3DPEHPK3PXP"),
                ("note", "PIN im Safe")
            ]
        );
        assert_eq!(entries[1].key, "WLAN-Buero");
        assert_eq!(entries[1].kind, ItemType::Note);
        assert_eq!(fields(&entries[1]), [("note", "SSID kajo\npw: abc")]);
        assert_eq!(entries[2].url.as_deref(), Some("https://github.com/login"));
        assert_eq!(
            fields(&entries[2]),
            [("password", "gh-pass"), ("note", "recovery: 1234")]
        );
    }

    #[test]
    fn onepassword_with_tags_and_cards() {
        let csv = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
            Amazon,https://amazon.de,leo,pw1,otpauth://totp/x?secret=ABC,false,false,\"shop,privat\",\n";
        let entries = parse(Source::OnePassword, csv.as_bytes()).unwrap();
        assert_eq!(entries[0].labels, ["shop", "privat"]);
        assert_eq!(
            fields(&entries[0]),
            [("password", "pw1"), ("totp", "otpauth://totp/x?secret=ABC")]
        );

        let cards = "title,cardholder name,number,verification number,expiry date,notes\n\
            Visa,Leonard D,4111111111111111,123,12/29,\n";
        let entries = parse(Source::OnePassword, cards.as_bytes()).unwrap();
        assert_eq!(entries[0].kind, ItemType::Card);
        assert_eq!(
            fields(&entries[0]),
            [
                ("number", "4111111111111111"),
                ("cvc", "123"),
                ("expiry", "12/29"),
                ("cardholder", "Leonard D")
            ]
        );
    }

    #[test]
    fn chrome_names_from_host_when_missing() {
        let csv = "name,url,username,password,note\n\
            ,https://www.example.com/a,leo,pw,\n\
            accounts.google.com,https://accounts.google.com/,leo@gmail.com,pw2,\n";
        let entries = parse(Source::Chrome, csv.as_bytes()).unwrap();
        assert_eq!(entries[0].key, "example.com");
        assert_eq!(entries[1].key, "accounts.google.com");
    }

    #[test]
    fn keepass_drops_the_root_group() {
        let csv = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
            \"Root/Server/Prod\",\"DB admin\",\"postgres\",\"pw\",\"\",\"\",\"\",\"0\",\"2024\",\"2024\"\n\
            \"Root\",\"Mail\",\"leo\",\"pw2\",\"https://mail.example\",\"\",\"\",\"0\",\"2024\",\"2024\"\n";
        let entries = parse(Source::Keepass, csv.as_bytes()).unwrap();
        assert_eq!(entries[0].key, "Server/Prod/DB-admin");
        assert_eq!(entries[1].key, "Mail");
    }

    #[test]
    fn rejects_files_that_are_not_exports() {
        let Err(err) = parse(Source::Chrome, "a,b\n1,2\n".as_bytes()) else {
            panic!("parsed")
        };
        assert!(format!("{err:#}").contains("does not look like"));
    }

    #[test]
    fn names_are_valid_keys() {
        for name in [
            "...hidden",
            "-dash",
            "a/b//c",
            "Ünïcödé €uro & Co. @ Home",
            "日本語",
            &"x".repeat(300),
        ] {
            let key = key_for(&[segment("Über/Ordner"), segment("Zweiter")], name);
            vault::validate_key_name(&key).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        assert_eq!(segment("Ünïcödé €uro & Co."), "Uenicoede-uro-and-Co.");
    }

    fn login(key: &str, url: &str, user: &str, pw: &str) -> Entry {
        Entry {
            row: 0,
            key: key.to_owned(),
            kind: ItemType::Login,
            url: Some(url.to_owned()),
            username: Some(user.to_owned()),
            labels: Vec::new(),
            fields: vec![("password", Zeroizing::new(pw.to_owned()))],
        }
    }

    fn note(key: &str, text: &str) -> Entry {
        Entry {
            row: 0,
            key: key.to_owned(),
            kind: ItemType::Note,
            url: None,
            username: None,
            labels: Vec::new(),
            fields: vec![("note", Zeroizing::new(text.to_owned()))],
        }
    }

    #[test]
    fn proton_pass_types_vaults_and_email() {
        let csv = "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
            login,Hetzner,https://accounts.hetzner.com/login,leo@traumventures.de,,hz-pass,,otpauth://totp/x?secret=JBSWY3DP,1,2,Work\n\
            login,Netflix,https://www.netflix.com,leo@example.com,leo,nf-pass,,,1,2,Personal\n\
            note,Server-Notiz,,,,,root pw im Safe,,1,2,Work\n\
            creditCard,Visa,,,,,4111 1111 1111 1111,,1,2,Personal\n\
            alias,alias@pm.me,,alias@pm.me,,,,,1,2,Personal\n";
        let entries = parse(Source::Proton, csv.as_bytes()).unwrap();
        let rows: Vec<_> = entries
            .iter()
            .map(|e| (e.row, e.key.as_str(), e.kind, e.username.as_deref()))
            .collect();
        assert_eq!(
            rows,
            [
                (
                    1,
                    "Work/Hetzner",
                    ItemType::Login,
                    Some("leo@traumventures.de")
                ),
                (2, "Personal/Netflix", ItemType::Login, Some("leo")),
                (3, "Work/Server-Notiz", ItemType::Note, None),
                (4, "Personal/Visa", ItemType::Card, None),
            ]
        );
        assert_eq!(
            fields(&entries[0]),
            [
                ("password", "hz-pass"),
                ("totp", "otpauth://totp/x?secret=JBSWY3DP")
            ]
        );
    }

    #[test]
    fn metadata_holds_no_values_and_sort_files_are_checked() {
        let entries = vec![
            Entry {
                row: 1,
                ..login(
                    "Work/Hetzner",
                    "https://accounts.hetzner.com/",
                    "leo",
                    "hz-pass",
                )
            },
            Entry {
                row: 2,
                ..note("Work/Notiz", "root pw im Safe")
            },
        ];
        let json = serde_json::to_string(&metadata(&entries)).unwrap();
        assert!(
            !json.contains("hz-pass") && !json.contains("root pw") && !json.contains("password")
        );
        assert!(json.contains(r#""host":"accounts.hetzner.com""#), "{json}");
        let sort = read_sort(
            r#"{"items":[{"id":1,"key":"Work/Hetzner","class":"geschäftlich","reason":"Hosting"},{"id":2,"class":"unsure"}]}"#,
            &entries,
        )
        .unwrap();
        assert_eq!(
            (sort[&1].class, sort[&2].class),
            (Class::Business, Class::Unsure)
        );
        assert!(read_sort(r#"[{"id":1,"key":"Other","class":"private"}]"#, &entries).is_err());
        assert!(read_sort(r#"[{"id":9,"class":"private"}]"#, &entries).is_err());
    }

    #[test]
    fn plan_skips_duplicates_and_renames_collisions() {
        let mut existing = Item::new(ItemType::Login);
        existing.url = Some("https://github.com/login".into());
        existing.username = Some("Leo".into());
        let mut secrets = BTreeMap::new();
        secrets.insert("github".to_owned(), existing);
        secrets.insert("wifi".to_owned(), Item::new(ItemType::Note));
        let plan = plan(
            &secrets,
            vec![
                // Same site and account as the vault item.
                login("GitHub", "http://www.github.com/login/", "leo", "x"),
                // Same name, other account: renamed.
                login("github", "https://github.com", "work", "y"),
                // Twice in the file.
                login("mail", "https://mail.example", "leo", "z"),
                login("mail", "https://mail.example", "leo", "z"),
                // A note of a name the vault has.
                note("wifi", "a"),
                // Two different notes of one name: both kept.
                note("pin", "1"),
                note("pin", "2"),
                note("pin", "1"),
            ],
        );
        let new: Vec<_> = plan.new.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(new, ["github-2", "mail", "pin", "pin-2"]);
        let dup: Vec<_> = plan
            .duplicates
            .iter()
            .map(|(e, k)| (e.key.as_str(), k.as_str()))
            .collect();
        assert_eq!(
            dup,
            [
                ("GitHub", "github"),
                ("mail", "mail"),
                ("wifi", "wifi"),
                ("pin", "pin")
            ]
        );
    }
}
