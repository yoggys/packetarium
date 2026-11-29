//! Remembered choices (interface, promiscuous mode, capture filter), kept in a
//! small text file next to the saved filters:
//! Windows `%APPDATA%\Packetarium\settings.txt`, elsewhere `~/.config/Packetarium/settings.txt`.

use std::path::PathBuf;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Capture device name (not its description, which can repeat).
    pub device: Option<String>,
    pub promisc: Option<bool>,
    pub capture_filter: Option<String>,
    /// Ask for administrator rights (Windows prompt) when the app starts.
    pub admin_on_start: Option<bool>,
    /// Packet-list columns (keys like "time"), in no particular order.
    pub columns: Option<Vec<String>>,
    /// "relative", "delta", "clock" or "epoch".
    pub time_format: Option<String>,
    /// Row colouring rules: (colour "#rrggbb", display filter). None = defaults.
    pub color_rules: Option<Vec<(String, String)>>,
    /// Recently opened capture files, newest first.
    pub recent: Vec<String>,
    /// Packets kept in memory (0 = unlimited).
    pub max_packets: Option<u64>,
    /// When the limit is reached, older packets are saved here instead of dropped.
    pub autosave_dir: Option<String>,
    /// TLS key log file (SSLKEYLOGFILE format) used to decrypt HTTPS.
    pub keylog: Option<String>,
}

pub fn path() -> Option<PathBuf> {
    Some(crate::saved::config_base()?.join("Packetarium").join("settings.txt"))
}

fn clean(s: &str) -> String {
    s.replace(['\n', '\r'], " ").trim().to_string()
}

pub fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "device" if !v.is_empty() => s.device = Some(v.to_string()),
            "promiscuous" => s.promisc = Some(v != "false"),
            "capture_filter" => s.capture_filter = Some(v.to_string()),
            "ask_admin_on_start" => s.admin_on_start = Some(v != "false"),
            "columns" => s.columns = Some(v.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect()),
            "time_format" if !v.is_empty() => s.time_format = Some(v.to_string()),
            "color_rules" if v == "none" => s.color_rules = Some(Vec::new()),
            "color_rule" => {
                if let Some((c, f)) = v.split_once(' ') {
                    s.color_rules.get_or_insert_with(Vec::new).push((c.to_string(), f.trim().to_string()));
                }
            }
            "recent" if !v.is_empty() => s.recent.push(v.to_string()),
            "max_packets" => s.max_packets = v.parse().ok(),
            "autosave_dir" if !v.is_empty() => s.autosave_dir = Some(v.to_string()),
            "keylog" if !v.is_empty() => s.keylog = Some(v.to_string()),
            _ => {}
        }
    }
    s
}

pub fn serialize(s: &Settings) -> String {
    let mut out = String::from("# Packetarium settings\n");
    if let Some(d) = &s.device {
        out.push_str(&format!("device={}\n", clean(d)));
    }
    if let Some(p) = s.promisc {
        out.push_str(&format!("promiscuous={p}\n"));
    }
    if let Some(f) = &s.capture_filter {
        out.push_str(&format!("capture_filter={}\n", clean(f)));
    }
    if let Some(a) = s.admin_on_start {
        out.push_str(&format!("ask_admin_on_start={a}\n"));
    }
    if let Some(c) = &s.columns {
        out.push_str(&format!("columns={}\n", c.join(",")));
    }
    if let Some(t) = &s.time_format {
        out.push_str(&format!("time_format={}\n", clean(t)));
    }
    match &s.color_rules {
        Some(rules) if rules.is_empty() => out.push_str("color_rules=none\n"),
        Some(rules) => {
            for (c, f) in rules {
                out.push_str(&format!("color_rule={} {}\n", clean(c), clean(f)));
            }
        }
        None => {}
    }
    for r in &s.recent {
        out.push_str(&format!("recent={}\n", clean(r)));
    }
    if let Some(m) = s.max_packets {
        out.push_str(&format!("max_packets={m}\n"));
    }
    if let Some(d) = &s.autosave_dir {
        out.push_str(&format!("autosave_dir={}\n", clean(d)));
    }
    if let Some(k) = &s.keylog {
        out.push_str(&format!("keylog={}\n", clean(k)));
    }
    out
}

pub fn load() -> Settings {
    path().and_then(|p| std::fs::read_to_string(p).ok()).map(|t| parse(&t)).unwrap_or_default()
}

pub fn store(s: &Settings) -> Result<(), String> {
    let p = path().ok_or("no config folder found")?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&p, serialize(s)).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Settings {
            device: Some(r"\Device\NPF_{1234-ABCD}".into()),
            promisc: Some(false),
            capture_filter: Some("host == 10.0.0.5 && port == 443".into()),
            admin_on_start: Some(false),
            columns: Some(vec!["no".into(), "time".into(), "info".into()]),
            time_format: Some("delta".into()),
            color_rules: Some(vec![("#ff6b6b".into(), "tcp.problem".into()), ("#5ad1ff".into(), "dns || mdns".into())]),
            recent: vec![r"C:\caps\a b.pcap".into(), "/tmp/x.pcapng".into()],
            max_packets: Some(1_000_000),
            autosave_dir: Some(r"D:\captures".into()),
            keylog: Some(r"C:\Users\me\sslkeys.log".into()),
        };
        assert_eq!(parse(&serialize(&s)), s);
        assert_eq!(parse("junk\ndevice=\n"), Settings::default());
        let none = Settings { color_rules: Some(Vec::new()), ..Default::default() };
        assert_eq!(parse(&serialize(&none)), none);
    }
}
