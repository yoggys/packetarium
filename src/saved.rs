//! Saved display / capture filters, kept in a small text file in the user's
//! config folder (Windows: %APPDATA%\Packetarium\filters.txt).

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterKind {
    Display,
    Capture,
}

impl FilterKind {
    fn tag(self) -> &'static str {
        match self {
            FilterKind::Display => "display",
            FilterKind::Capture => "capture",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedFilter {
    pub kind: FilterKind,
    /// Optional friendly name; empty means "show the filter itself".
    pub name: String,
    pub filter: String,
}

impl SavedFilter {
    pub fn label(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.filter
        } else {
            &self.name
        }
    }
}

pub(crate) fn config_base() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }
}

pub fn path() -> Option<PathBuf> {
    Some(config_base()?.join("Packetarium").join("filters.txt"))
}

/// Where earlier versions kept the file (read once, if the new one doesn't exist yet).
fn legacy_path() -> Option<PathBuf> {
    Some(config_base()?.join("netlens").join("filters.txt"))
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ").trim().to_string()
}

pub fn parse(text: &str) -> Vec<SavedFilter> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let kind = match parts.next()? {
                "display" => FilterKind::Display,
                "capture" => FilterKind::Capture,
                _ => return None,
            };
            let name = parts.next()?.to_string();
            let filter = parts.next()?.to_string();
            (!filter.trim().is_empty()).then_some(SavedFilter { kind, name, filter })
        })
        .collect()
}

pub fn serialize(list: &[SavedFilter]) -> String {
    let mut s = String::from("# Packetarium saved filters: kind<TAB>name<TAB>filter\n");
    for f in list {
        s.push_str(&format!("{}\t{}\t{}\n", f.kind.tag(), clean(&f.name), clean(&f.filter)));
    }
    s
}

pub fn load() -> Vec<SavedFilter> {
    path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .or_else(|| legacy_path().and_then(|p| std::fs::read_to_string(p).ok()))
        .map(|t| parse(&t))
        .unwrap_or_default()
}

pub fn store(list: &[SavedFilter]) -> Result<(), String> {
    let p = path().ok_or("no config folder found")?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&p, serialize(list)).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let list = vec![
            SavedFilter { kind: FilterKind::Display, name: "game server".into(), filter: "host 148.113.198.99 && tcp".into() },
            SavedFilter { kind: FilterKind::Capture, name: "".into(), filter: "tcp port 7002".into() },
        ];
        let text = serialize(&list);
        assert_eq!(parse(&text), list);
        assert_eq!(list[1].label(), "tcp port 7002");
        assert!(parse("junk\ncapture\tx\t\n").is_empty());
    }
}
