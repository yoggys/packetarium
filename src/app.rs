//! The egui application: capture controls, filters (with a builder that drops
//! down under each filter box), packet list, conversations, message splitter,
//! overview statistics and decoded previews.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, pos2, text::LayoutJob, vec2, Align2, Color32, CornerRadius, FontId, Rect, RichText, Sense, TextFormat};
use egui_extras::{Column, TableBuilder};

use crate::assoc;
use crate::capture::{self, CaptureEvent, CaptureHandle, DeviceInfo};
use crate::clock;
use crate::convview;
use crate::decode::{self, frames, human_bytes, jq, json::Json, quicdec, tlsdec, Section};
use crate::driver;
use crate::elevation;
use crate::export;
use crate::filter::{self, Filter, NameMap};
use crate::hexview::{self, Span};
use crate::icon;
use crate::icons::{self, Icon, IconButton};
use crate::inflate::{inflate, raw_inflater};
use crate::jsonview::{json_tree, text_lines, text_marked, Highlight, BIG_TEXT};
use crate::overview::{self, Stats};
use crate::packet::ParsedPacket;
use crate::packet::{Layer, TCP_NOTES};
use crate::procs::ProcessMap;
use crate::saved::{self, FilterKind, SavedFilter};
use crate::search::{self, PacketHit, Pattern};
use crate::settings::{self, Settings};
use crate::stream::{Chunk, Stream, StreamTable};
use crate::theme::{self, chip, rgba, with_alpha};
use crate::titlebar;

/// Most Find matches highlighted in one stream, and in one packet.
const MAX_STREAM_HITS: usize = 10_000;
const MAX_PACKET_HITS: usize = 1_000;
/// Max bytes shown in a message's Text tab.
const MESSAGE_TEXT_LIMIT: usize = 256 * 1024;
/// Events taken from the capture channel per frame (keeps the UI responsive).
const EVENTS_PER_FRAME: usize = 20_000;
/// The display filter applies this long after you stop typing.
const LIVE_FILTER_DELAY: Duration = Duration::from_millis(250);
const DISPLAY_FILTER_ID: &str = "display_filter_input";
const CAPTURE_FILTER_ID: &str = "capture_filter_input";
const FIND_ID: &str = "find_input";

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum Tab {
    Packets,
    Streams,
    Overview,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum PacketTab {
    Decoded,
    Layers,
    Hex,
    Text,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum StreamTab {
    Messages,
    Conversation,
    Decoded,
    Hex,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum MsgTab {
    Json,
    Text,
    Hex,
    Strings,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum SourceKind {
    Device,
    File,
}

/// Whether the capture driver is ready; until it is, the app shows the setup screen.
enum DriverSetup {
    Ready,
    Missing,
    Working { rx: Receiver<driver::Progress>, step: String },
    Failed(String),
}

/// Columns of the packet list (Info is always last and fills the rest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Col {
    No,
    Time,
    Source,
    Destination,
    Protocol,
    Length,
    Process,
    Info,
}

impl Col {
    const ALL: [Col; 8] = [Col::No, Col::Time, Col::Source, Col::Destination, Col::Protocol, Col::Length, Col::Process, Col::Info];

    fn title(self) -> &'static str {
        match self {
            Col::No => "No.",
            Col::Time => "Time",
            Col::Source => "Source",
            Col::Destination => "Destination",
            Col::Protocol => "Protocol",
            Col::Length => "Length",
            Col::Process => "Program",
            Col::Info => "Info",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Col::No => "no",
            Col::Time => "time",
            Col::Source => "source",
            Col::Destination => "destination",
            Col::Protocol => "protocol",
            Col::Length => "length",
            Col::Process => "process",
            Col::Info => "info",
        }
    }

    fn from_key(k: &str) -> Option<Col> {
        Col::ALL.into_iter().find(|c| c.key() == k)
    }

    fn column(self, time: TimeFmt) -> Column {
        match self {
            Col::No => Column::initial(64.0).at_least(40.0),
            Col::Time => Column::initial(match time {
                TimeFmt::Date => 200.0,
                TimeFmt::Clock => 120.0,
                TimeFmt::Epoch => 140.0,
                _ => 90.0,
            })
            .at_least(60.0),
            Col::Source | Col::Destination => Column::initial(210.0).at_least(80.0).clip(true),
            Col::Protocol => Column::initial(68.0).at_least(40.0),
            Col::Length => Column::initial(60.0).at_least(40.0),
            Col::Process => Column::initial(120.0).at_least(50.0).clip(true),
            Col::Info => Column::remainder().at_least(240.0).clip(true),
        }
    }

    /// The column's starting width: what the table needs before it scrolls sideways.
    fn start_width(self, time: TimeFmt) -> f32 {
        match self {
            Col::No => 64.0,
            Col::Time => match time {
                TimeFmt::Date => 200.0,
                TimeFmt::Clock => 120.0,
                TimeFmt::Epoch => 140.0,
                _ => 90.0,
            },
            Col::Source | Col::Destination => 210.0,
            Col::Protocol => 68.0,
            Col::Length => 60.0,
            Col::Process => 120.0,
            Col::Info => 240.0,
        }
    }
}

/// How the Time column shows timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeFmt {
    Relative,
    Delta,
    Clock,
    Date,
    Epoch,
}

impl TimeFmt {
    const ALL: [TimeFmt; 5] = [TimeFmt::Relative, TimeFmt::Delta, TimeFmt::Clock, TimeFmt::Date, TimeFmt::Epoch];

    fn key(self) -> &'static str {
        match self {
            TimeFmt::Relative => "relative",
            TimeFmt::Delta => "delta",
            TimeFmt::Clock => "clock",
            TimeFmt::Date => "date",
            TimeFmt::Epoch => "epoch",
        }
    }

    fn label(self) -> &'static str {
        match self {
            TimeFmt::Relative => "Seconds since the first packet",
            TimeFmt::Delta => "Seconds since the previous shown packet",
            TimeFmt::Clock => "Time of day (local)",
            TimeFmt::Date => "Date and time (local)",
            TimeFmt::Epoch => "Unix time",
        }
    }

    fn header(self) -> &'static str {
        match self {
            TimeFmt::Relative => "Time",
            TimeFmt::Delta => "Δ Time",
            TimeFmt::Clock => "Clock",
            TimeFmt::Date => "Date & time",
            TimeFmt::Epoch => "Unix time",
        }
    }
}

/// A row colour for packets matching a display filter.
struct ColorRule {
    color: Color32,
    filter: String,
    compiled: Option<Filter>,
    error: Option<String>,
}

impl ColorRule {
    fn new(color: Color32, filter: &str) -> Self {
        let mut r = ColorRule { color, filter: filter.to_string(), compiled: None, error: None };
        r.recompile();
        r
    }

    fn recompile(&mut self) {
        match Filter::parse(&self.filter) {
            Ok(f) => {
                self.compiled = f;
                self.error = None;
            }
            Err(e) => {
                self.compiled = None;
                self.error = Some(e);
            }
        }
    }
}

fn default_color_rules() -> Vec<ColorRule> {
    vec![
        ColorRule::new(Color32::from_rgb(255, 99, 99), "tcp.problem"),
        ColorRule::new(Color32::from_rgb(255, 190, 80), "arp || icmp || icmpv6"),
        ColorRule::new(Color32::from_rgb(90, 200, 255), "dns || mdns || llmnr"),
    ]
}

fn color_hex(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

fn parse_color(s: &str) -> Option<Color32> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some(Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportKind {
    Pcap,
    PacketsCsv,
    PacketsJson,
    StreamsCsv,
    Har,
}

/// A loaded TLS key log, re-read when the file changes.
struct KeyLogState {
    path: String,
    keys: tlsdec::KeyLog,
    modified: Option<std::time::SystemTime>,
    checked: Instant,
}

/// A conversation's decryption, kept up to date as the conversation grows:
/// only data that arrived since the last update is decrypted.
struct DecState {
    /// The stream version it was last brought up to.
    version: u64,
    at: Instant,
    /// A description, or why it couldn't be decrypted.
    result: Result<String, String>,
    /// The session and the copy it fills; None until the connection's keys are found.
    live: Option<Live>,
}

struct Live {
    session: DecSession,
    /// The stream with its data replaced by the decrypted data.
    copy: Stream,
    /// The stream's `trimmed` when the session started: data cut from its
    /// start since then means starting over.
    trimmed: u64,
    /// The server certificate's description, and the size of the server
    /// handshake it was read from.
    cert: (usize, Option<String>),
    /// Tells this copy apart from earlier ones of the same stream.
    serial: u64,
}

enum DecSession {
    Tls(Box<tlsdec::Session>),
    Quic(Box<quicdec::Session>),
}

impl DecState {
    /// Decrypted without problems so far, so new keys can't add anything.
    fn complete(&self) -> bool {
        self.result.is_ok()
            && self.live.as_ref().is_some_and(|l| match &l.session {
                DecSession::Tls(t) => t.problem.is_none(),
                DecSession::Quic(q) => q.status() == Ok(None),
            })
    }
}

/// How much of the start of each direction is read to find a TLS connection's hellos.
const HELLO_BYTES: usize = 256 * 1024;

/// Find the keys of a conversation and decrypt what it holds so far.
fn start_decrypting(s: &Stream, keys: &tlsdec::KeyLog, salt: u64) -> DecState {
    let session = if s.app == Some("quic") {
        let datagrams: Vec<(bool, f64, &[u8])> = s.chunks.iter().map(|c| (c.from_client, c.ts, c.data.as_slice())).collect();
        quicdec::Session::new(&datagrams, keys).map(|q| DecSession::Quic(Box::new(q)))
    } else {
        tlsdec::Session::new(&s.side_bytes(true, 0, HELLO_BYTES), &s.side_bytes(false, 0, HELLO_BYTES), keys)
            .map(|t| DecSession::Tls(Box::new(t)))
    };
    match session {
        Ok(session) => {
            advance_decrypting(Live { session, copy: s.decrypted_base(salt), trimmed: s.trimmed, cert: (0, None), serial: salt }, s)
        }
        Err(e) => DecState { version: s.version, at: Instant::now(), result: Err(e), live: None },
    }
}

/// Decrypt what arrived in a conversation since the session last read it.
fn advance_decrypting(mut live: Live, s: &Stream) -> DecState {
    live.copy.sync_from(s);
    let (summary, problem, server_hs, tls13) = match &mut live.session {
        DecSession::Tls(t) => {
            let mut pieces = Vec::new();
            for from_client in [true, false] {
                if let Some(p) = t.position(from_client) {
                    let data = s.side_bytes(from_client, p, usize::MAX);
                    pieces.extend(t.feed(from_client, &data).into_iter().map(|(o, d)| (from_client, o, d)));
                }
            }
            live.copy.append_decrypted(s, pieces);
            let problem = t.problem.as_ref().map(|p| format!("Stopped early: {p}"));
            (Ok(t.summary()), problem, t.handshake[1].clone(), t.version == 0x0304)
        }
        DecSession::Quic(q) => {
            let datagrams: Vec<(bool, f64, &[u8])> =
                s.chunks.iter().skip(q.next()).map(|c| (c.from_client, c.ts, c.data.as_slice())).collect();
            let pieces = q.update(&datagrams);
            let [_, server_hs] = q.handshake();
            let alpn = q.alpn(&server_hs);
            live.copy.append_quic(pieces, alpn.as_deref().is_some_and(|a| a.starts_with("h3")));
            match q.status() {
                Ok(problem) => (Ok(q.summary(alpn.as_deref())), problem.map(|p| format!("Not everything decrypted: {p}")), server_hs, true),
                Err(e) => (Err(e), None, Vec::new(), true),
            }
        }
    };
    if live.cert.0 != server_hs.len() {
        live.cert = (server_hs.len(), server_certificate(&server_hs, tls13));
    }
    let result = summary.map(|mut info| {
        if let Some(p) = problem {
            info.push_str(&format!("\n{p}"));
        }
        if let Some(c) = &live.cert.1 {
            info.push_str(&format!("\n\nServer certificate\n{c}"));
        }
        info
    });
    DecState { version: s.version, at: Instant::now(), result, live: Some(live) }
}

/// Which data [`view_stream`] shows: the decrypted copy's serial (0 for the
/// stream itself), and how often the stream's start was cut.
fn view_source(streams: &StreamTable, decrypted: &HashMap<usize, DecState>, sid: usize) -> (u64, u64) {
    let serial = decrypted.get(&sid).filter(|d| d.result.is_ok()).and_then(|d| d.live.as_ref()).map_or(0, |l| l.serial);
    (serial, streams.streams[sid].trimmed)
}

/// The stream to show: its decrypted copy when there is one.
fn view_stream<'a>(streams: &'a StreamTable, decrypted: &'a HashMap<usize, DecState>, sid: usize) -> &'a Stream {
    decrypted.get(&sid).filter(|d| d.result.is_ok()).and_then(|d| d.live.as_ref()).map(|l| &l.copy).unwrap_or(&streams.streams[sid])
}

/// The server's first certificate in a decrypted handshake, described.
fn server_certificate(server_handshake: &[u8], tls13: bool) -> Option<String> {
    decode::tls::handshake_messages(server_handshake)
        .into_iter()
        .filter(|m| m.0 == 11)
        .flat_map(|m| decode::tls::certificates(m.1, tls13))
        .next()
        .map(|c| c.describe())
}

/// The Find bar (Ctrl+F): matches across packets or streams.
struct Find {
    open: bool,
    text: String,
    mode: search::Mode,
    case_sensitive: bool,
    /// Matching packet indices (Packets tab) or stream ids (Streams tab).
    results: Vec<usize>,
    current: Option<usize>,
    error: Option<String>,
    /// What the results were computed for: (text, mode, case, tab, filter generation,
    /// packet or stream count, decrypted streams).
    key: Option<(String, search::Mode, bool, Tab, u64, usize, usize)>,
    /// The compiled pattern, while the text is valid.
    pattern: Option<Pattern>,
    /// Every match in the selected stream (Streams tab).
    stream_hits: Option<StreamHits>,
    /// The current match among `stream_hits`.
    hit_index: Option<usize>,
    /// Frames left to bring the current stream match into view. A scroll offset
    /// is limited by the content size of the frame before, which a view that was
    /// just opened or rebuilt doesn't have yet, so it's applied twice.
    scroll_frames: u8,
    /// After jumping to a packet: (packet index, byte offset of its first match, frames left).
    packet_scroll: Option<(usize, usize, u8)>,
    /// The Find box had the cursor; it keeps it until you click elsewhere, press Tab or Escape.
    keep_focus: bool,
    /// When the text was last edited: the search runs once typing pauses.
    edited: Option<Instant>,
    focus: bool,
}

/// Every Find match in one stream's data (its decrypted copy when there is one).
struct StreamHits {
    sid: usize,
    version: u64,
    at: Instant,
    /// How long the search took.
    cost: Duration,
    /// (chunk index, byte range in the chunk), in order.
    hits: Vec<(usize, std::ops::Range<usize>)>,
}

impl Default for Find {
    fn default() -> Self {
        Find {
            open: false,
            text: String::new(),
            mode: search::Mode::Text,
            case_sensitive: false,
            results: Vec::new(),
            current: None,
            error: None,
            key: None,
            pattern: None,
            stream_hits: None,
            hit_index: None,
            scroll_frames: 0,
            packet_scroll: None,
            keep_focus: false,
            edited: None,
            focus: false,
        }
    }
}

/// What the message in the status bar is about, which sets its icon.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    /// Something is under way (a spinner while it is).
    Busy,
    /// A live capture is running (a pulsing dot while it is).
    Live,
    /// Something finished (a check mark).
    Done,
    Info,
    /// Something didn't happen, or needs attention.
    Warn,
}

/// The latest event, shown at the bottom left.
struct Status {
    kind: StatusKind,
    text: String,
}

impl Status {
    fn new(kind: StatusKind, text: impl Into<String>) -> Status {
        Status { kind, text: text.into() }
    }
}

/// What was clicked on the capture row this frame.
#[derive(Default)]
struct BarActions {
    refresh: bool,
    start: bool,
    stop: bool,
    clear: bool,
    elevate: bool,
    open_file: bool,
    export: Option<ExportKind>,
    open_recent: Option<String>,
}

/// What "Save" writes for a conversation.
#[derive(Clone, Copy)]
enum SaveKind {
    Text,
    Client,
    Server,
    Messages,
    MessagesJson,
    Har,
}

/// Where the packet list was scrolled last frame, to tell when the user scrolls
/// away from the newest packets or back down to them.
#[derive(Clone, Copy, Default)]
struct ListScroll {
    offset: f32,
    content: f32,
    max: f32,
    /// Until when (app time) the last wheel or scrollbar input counts as the user's.
    user_until: f64,
}

struct PacketCache {
    idx: usize,
    /// Decoded layers: packets are stored without them (see `packet::parse_with_layers`).
    layers: Vec<Layer>,
    text: String,
    decoded: Vec<Section>,
    spans: Vec<Span>,
}

/// The Decoded tab's sections.
struct StreamCache {
    sid: usize,
    version: u64,
    decoded: Vec<Section>,
    built_at: Instant,
    /// How long building it took.
    cost: Duration,
}

/// The Conversation tab's rows (only the ones on screen are laid out).
struct ConvCache {
    sid: usize,
    /// Which data the rows are for: the decrypted copy's serial (0 for the
    /// stream itself) and the stream's `trimmed`.
    source: (u64, u64),
    version: u64,
    rows: convview::Rows,
    /// A new width waiting to settle before a big conversation is wrapped again.
    resize: Option<(usize, Instant)>,
}

/// Font of the Conversation tab.
fn conv_font() -> FontId {
    FontId::monospace(12.5)
}

/// Conversations bigger than this are wrapped again for a new width only once it stops changing.
const CONV_RESIZE_SETTLE_BYTES: usize = 1 << 20;

struct MsgCache {
    sid: usize,
    version: u64,
    list: frames::MessageList,
    built_at: Instant,
    /// How long building it took.
    cost: Duration,
}

/// While capturing, a view of a growing conversation that took `cost` to
/// build is rebuilt at most every `min`, or less often when building is slow,
/// so it never takes more than a tenth of the time.
fn rebuild_due(built_at: Instant, cost: Duration, min: Duration) -> bool {
    built_at.elapsed() >= min.max(cost * 10)
}

struct MsgDetail {
    key: (usize, u64, usize),
    docs: Vec<(usize, Json)>,
    /// The JSON query these results are for, and its results (pretty-printed).
    query: Option<(String, Vec<String>)>,
    /// The binary encoding the documents were decoded from (Protobuf, …), if any.
    format: Option<&'static str>,
    /// Pretty-printed documents, made when the Text view is first shown.
    pretty: Option<Vec<String>>,
    text: String,
    strings: Vec<(usize, String)>,
    spans: Vec<Span>,
}

struct HexRows {
    sid: usize,
    /// See `ConvCache::source`.
    source: (u64, u64),
    version: u64,
    index: convview::HexIndex,
}

struct StatsCache {
    key: (u64, usize, usize),
    built_at: Instant,
    stats: Stats,
}

/// (field, description, operators, value hint, usable in the capture filter)
const BUILDER_FIELDS: &[(&str, &str, &[&str], &str, bool)] = &[
    ("host", "either address", &["==", "!=", "contains"], "10.0.0.5, 10.0.0.0/24 or example.com", true),
    ("src", "source address", &["==", "!="], "192.168.1.10", true),
    ("dst", "destination address", &["==", "!="], "8.8.8.8", true),
    ("port", "either port", &["==", "!=", ">", "<"], "443 or 8000-8080", true),
    ("sport", "source port", &["==", "!=", ">", "<"], "51000", true),
    ("dport", "destination port", &["==", "!=", ">", "<"], "443", true),
    ("proto", "protocol", &["==", "!="], "tcp, udp, dns …", true),
    ("len", "packet length", &[">", "<", ">=", "<=", "=="], "1000", true),
    ("payload", "payload bytes", &["contains", "~", "=="], "text, or hex like 0x1603", false),
    ("info", "Info column text", &["contains", "~"], "login", false),
    ("stream", "conversation number", &["==", "!="], "3", false),
    ("process", "program (live capture)", &["==", "!=", "contains"], "game.exe", false),
    (
        "tcp problem",
        "TCP analysis",
        &["is", "is not"],
        "retransmission, out_of_order, duplicate_ack, zero_window, reset, keep_alive or any",
        false,
    ),
];

const EXAMPLES: &[(&str, &str)] = &[
    ("host 10.0.0.5", "traffic to or from one address"),
    ("host == example.com", "a site, via names learned from DNS / TLS"),
    ("tcp.port == 443", "HTTPS"),
    ("http", "plain HTTP"),
    ("dns", "DNS lookups"),
    ("tls && host contains cdn", "encrypted traffic to hosts with \"cdn\" in their name"),
    ("payload ~ \"password\"", "packets containing a word (any case)"),
    ("!(arp || dns || mdns)", "hide background chatter"),
    ("len > 1000", "big packets"),
    ("tcp.problem", "retransmissions, resets, zero windows…"),
    ("process contains game", "traffic of programs with \"game\" in their name (live capture)"),
    ("src == 192.168.0.0/16 && dst != 192.168.0.0/16", "LAN → internet"),
];

const CAPTURE_EXAMPLES: &[(&str, &str)] = &[
    ("host 10.0.0.5", "only traffic to or from one address"),
    ("tcp.port == 443", "HTTPS only"),
    ("dns", "DNS lookups (port 53)"),
    ("src == 192.168.1.0/24", "sent from one subnet"),
    ("!(port == 22)", "everything except SSH"),
    ("tcp && !(port == 443)", "TCP except HTTPS"),
    ("!(arp || mdns || port == 1900)", "skip local-network chatter"),
    ("len > 1000", "big packets only"),
];

const QUICK_PROTOS: &[&str] = &["http", "tls", "quic", "dns", "tcp", "udp", "icmp", "arp", "ipv6"];
const CAPTURE_PROTOS: &[&str] = &["tcp", "udp", "dns", "quic", "icmp", "arp", "ipv6"];
/// Local-network protocols (both filters understand them).
const LOCAL_PROTOS: &[&str] = &["dhcp", "mdns", "llmnr", "ssdp", "nbns", "ntp"];

/// Keyboard shortcuts by topic: (keys, action). "+" joins keys of one combination.
const SHORTCUT_GROUPS: &[(&str, &[(&str, &str)])] = &[
    (
        "Capture & files",
        &[("Ctrl+E", "Start or stop capturing"), ("Ctrl+O", "Import a capture file"), ("Ctrl+S", "Export the shown packets (.pcap)")],
    ),
    ("Views", &[("Ctrl+1", "Packets"), ("Ctrl+2", "Streams"), ("Ctrl+3", "Overview"), ("F1", "Open or close this help")]),
    (
        "Find & filter",
        &[
            ("Ctrl+F", "Find text, hex bytes or a regex"),
            ("F3", "Next match"),
            ("Shift+F3", "Previous match"),
            ("Ctrl+L", "Jump to the display filter"),
            ("Esc", "Close the filter builder or Find"),
        ],
    ),
];

/// Mouse actions: (gesture, what it does).
const MOUSE_ACTIONS: &[(&str, &str)] = &[
    ("Double-click a packet", "Open its conversation"),
    ("Right-click a packet or stream", "Filter by its host, port, program or conversation"),
    ("Drop a capture file on the window", "Open it"),
    ("Hover a byte in a hex view", "Read it as 16/32/64-bit numbers and floats"),
];

/// A cheat-sheet entry: (example, meaning, can be applied as is).
type FilterExample = (&'static str, &'static str, bool);

/// Filter cheat sheet by topic.
const FILTER_GROUPS: &[(&str, &[FilterExample])] = &[
    (
        "Addresses & ports",
        &[
            ("host == 10.0.0.5", "either address (host 10.0.0.5 works too)", false),
            ("host == example.com", "a name learned from DNS, TLS or HTTP", false),
            ("src == 192.168.0.0/16", "source address or network (dst for destination)", true),
            ("port == 443", "either port; sport / dport for one side", true),
            ("port == 8000-8080", "a range of ports (also < and >)", true),
            ("tcp.port == 80", "a port together with a protocol (udp.port too)", true),
        ],
    ),
    (
        "Protocols",
        &[
            ("tcp  udp  icmp  arp  ipv6", "transport and network protocols", false),
            ("dns  http  tls  quic", "application protocols", false),
            ("dhcp  ntp  ssdp  mdns  llmnr  nbns", "local-network protocols", false),
        ],
    ),
    (
        "Content",
        &[
            ("payload contains \"GET\"", "bytes in the payload; ~ ignores case", true),
            ("payload contains 0x160301", "hex bytes in the payload", true),
            ("info contains login", "text of the Info column", true),
            ("len > 1000", "packet length", true),
            ("stream == 12", "one conversation", false),
        ],
    ),
    (
        "Programs & TCP health",
        &[
            ("process == game.exe", "traffic of one program (live capture)", false),
            ("tcp.problem", "any TCP problem below", true),
            ("retransmission", "also fast_retransmission, spurious_retransmission, out_of_order, duplicate_ack, zero_window, reset", true),
            ("keep_alive", "keep-alive packets (normal, not a problem)", true),
        ],
    ),
    (
        "Combining",
        &[
            ("a && b", "both (and also works)", false),
            ("a || b", "either (or)", false),
            ("!a", "not (not a)", false),
            ("!(arp || dns || mdns)", "group with parentheses", true),
        ],
    ),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum HelpTab {
    Shortcuts,
    Filters,
    Tips,
    Settings,
}

/// What to do at launch (from the command line).
#[derive(Default)]
pub struct Startup {
    pub file: Option<String>,
    pub device: Option<String>,
    pub bpf: Option<String>,
    pub promisc: Option<bool>,
    /// Start capturing on `device` right away (used after relaunching as admin).
    pub autostart: bool,
}

impl Startup {
    /// `packetarium [file.pcap] [--capture DEV | --device DEV] [--bpf FILTER] [--no-promisc]`
    pub fn from_args(args: impl Iterator<Item = String>) -> Self {
        let mut s = Startup::default();
        let mut it = args;
        while let Some(a) = it.next() {
            match a.as_str() {
                "--capture" => {
                    s.device = it.next();
                    s.autostart = true;
                }
                "--device" => s.device = it.next(),
                "--bpf" => s.bpf = it.next(),
                "--no-promisc" => s.promisc = Some(false),
                elevation::NO_PROMPT_ARG => {}
                _ => s.file = Some(a),
            }
        }
        s
    }
}

pub struct PacketariumApp {
    // source selection
    devices: Vec<DeviceInfo>,
    selected_device: usize,
    source: SourceKind,
    file_path: String,
    /// Capture filter as typed (display-filter syntax or raw BPF).
    bpf: String,
    promisc: bool,
    capture: Option<CaptureHandle>,

    // data
    packets: Vec<ParsedPacket>,
    total_bytes: u64,
    streams: StreamTable,
    names: NameMap,
    first_ts: Option<f64>,

    // filters
    filter_text: String,
    filter: Option<Filter>,
    filter_error: Option<String>,
    filter_dirty: Option<Instant>,
    filtered: Vec<usize>,
    /// Bumped whenever the set of shown packets is recomputed (stats cache key).
    filter_gen: u64,
    stream_visible: Vec<bool>,
    visible_streams: Vec<usize>,
    names_dirty: bool,
    last_refilter: Instant,
    resolve_tx: Sender<(String, Vec<IpAddr>)>,
    resolve_rx: Receiver<(String, Vec<IpAddr>)>,
    resolving: HashSet<String>,
    pending_resolves: usize,
    /// Filter box whose builder dropdown is open.
    popup: Option<FilterKind>,
    /// Screen rects of the display / capture filter boxes (dropdown anchors).
    filter_rects: [Rect; 2],
    builder_target: FilterKind,
    builder_field: usize,
    builder_op: usize,
    builder_value: String,
    save_name: String,
    saved: Vec<SavedFilter>,
    /// Capture filter text the running / last capture was started with, and its kernel form.
    active_bpf_text: String,
    active_bpf: String,
    /// (typed text, kernel filter or error)
    bpf_check: Option<(String, Result<String, String>)>,
    bpf_pending: Option<String>,
    bpf_tx: Sender<(String, Result<String, String>)>,
    bpf_rx: Receiver<(String, Result<String, String>)>,

    // view state
    tab: Tab,
    packet_tab: PacketTab,
    stream_tab: StreamTab,
    msg_tab: MsgTab,
    selected_packet: Option<usize>,
    selected_stream: Option<usize>,
    selected_msg: Option<usize>,
    /// Scroll the message list to this row once.
    scroll_msg_row: Option<usize>,
    autoscroll: bool,
    packet_scroll: ListScroll,
    compact_binary: bool,
    json_as_text: bool,
    msg_search: String,
    msg_filtered: Vec<usize>,
    msg_filter_key: Option<(String, usize, u64)>,
    /// The message search as a JSON query (it starts with "."), or why it can't be one.
    msg_query: Option<Result<jq::Query, String>>,
    /// With a query: what it gives for each shown message (beside `msg_filtered`).
    msg_values: Vec<String>,
    packet_cache: Option<PacketCache>,
    stream_cache: Option<StreamCache>,
    conv_cache: Option<ConvCache>,
    msg_cache: Option<MsgCache>,
    msg_detail: Option<MsgDetail>,
    hex_rows: Option<HexRows>,
    stats: Option<StatsCache>,
    show_help: bool,
    help_tab: HelpTab,
    logo: Option<egui::TextureHandle>,

    status: Status,
    error: Option<String>,
    /// Running with admin rights (always true off Windows).
    elevated: bool,
    /// Ask for admin rights when the app starts (Windows).
    ask_admin: bool,
    /// Close this window (an elevated copy has taken over).
    close_requested: bool,
    /// Frames left in which to bring the window to the front after start.
    focus_frames: u8,
    /// Memory the app is using (status bar), how low the computer is, and when it was read.
    app_mem: Option<(u64, bool)>,
    app_mem_at: Option<Instant>,
    /// Last check for low system memory, and the last time it dropped packets.
    mem_checked: Instant,
    mem_trimmed: Option<Instant>,
    /// Report from a crash in the previous run, shown once at start.
    crash_report: Option<std::path::PathBuf>,
    /// Asked from the Columns menu: forget the saved layout at the start of the next frame.
    reset_layout: bool,
    /// Last settings written to disk, and when the current ones started to differ.
    saved_settings: Settings,
    settings_changed: Option<Instant>,
    driver: DriverSetup,
    /// Connection → program lookup while capturing live.
    procs: Option<ProcessMap>,
    any_process: bool,
    columns: Vec<Col>,
    find: Find,
    /// Scroll the packet / stream table to this row index once.
    scroll_packet_row: Option<usize>,
    /// Until when (app time) the packet list's Top / Jump to end buttons stay hidden after one was used.
    packet_jump_until: f64,
    scroll_stream_row: Option<usize>,
    /// Traffic graph of the selected stream: (stream id, packet count, client series, server series).
    stream_spark: Option<(usize, usize, Vec<u64>, Vec<u64>)>,
    time_fmt: TimeFmt,
    color_rules: Vec<ColorRule>,
    show_color_rules: bool,
    recent: Vec<String>,
    /// Packets kept in memory (0 = unlimited); the oldest half goes when full.
    max_packets: u64,
    /// Where dropped packets are saved (None = discard).
    autosave_dir: Option<String>,
    keylog: Option<KeyLogState>,
    /// A per-user environment change running in the background: Windows tells every
    /// open window about it, which can take seconds. Sends the message to show.
    env_job: Option<Receiver<Result<String, String>>>,
    /// Saving packets dropped by the memory limit, in the background.
    save_job: Option<Receiver<Result<String, String>>>,
    decrypted: HashMap<usize, DecState>,
    /// Numbers decrypted copies, so each has versions of its own.
    dec_serial: u64,
    /// How wide the capture row's buttons were last frame (they move to a row of their own when the row is too narrow).
    capture_buttons_w: f32,
}

fn kind_index(kind: FilterKind) -> usize {
    match kind {
        FilterKind::Display => 0,
        FilterKind::Capture => 1,
    }
}

impl PacketariumApp {
    pub fn new(cc: &eframe::CreationContext<'_>, startup: Startup) -> Self {
        theme::install(&cc.egui_ctx);
        let crashed = crate::crash::take_previous();
        if crate::dropfiles::needed() {
            crate::dropfiles::install(&cc.egui_ctx, crate::APP_NAME);
        }
        let (resolve_tx, resolve_rx) = mpsc::channel();
        let (bpf_tx, bpf_rx) = mpsc::channel();
        let mut app = PacketariumApp {
            devices: Vec::new(),
            selected_device: 0,
            source: SourceKind::Device,
            file_path: String::new(),
            bpf: String::new(),
            promisc: true,
            capture: None,
            packets: Vec::new(),
            total_bytes: 0,
            streams: StreamTable::default(),
            names: NameMap::new(),
            first_ts: None,
            filter_text: String::new(),
            filter: None,
            filter_error: None,
            filter_dirty: None,
            filtered: Vec::new(),
            filter_gen: 0,
            stream_visible: Vec::new(),
            visible_streams: Vec::new(),
            names_dirty: false,
            last_refilter: Instant::now(),
            resolve_tx,
            resolve_rx,
            resolving: HashSet::new(),
            pending_resolves: 0,
            popup: None,
            filter_rects: [Rect::NOTHING; 2],
            builder_target: FilterKind::Display,
            builder_field: 0,
            builder_op: 0,
            builder_value: String::new(),
            save_name: String::new(),
            saved: saved::load(),
            active_bpf_text: String::new(),
            active_bpf: String::new(),
            bpf_check: None,
            bpf_pending: None,
            bpf_tx,
            bpf_rx,
            tab: Tab::Packets,
            packet_tab: PacketTab::Decoded,
            stream_tab: StreamTab::Messages,
            msg_tab: MsgTab::Json,
            selected_packet: None,
            selected_stream: None,
            selected_msg: None,
            scroll_msg_row: None,
            autoscroll: true,
            packet_scroll: ListScroll::default(),
            compact_binary: true,
            json_as_text: false,
            msg_search: String::new(),
            msg_filtered: Vec::new(),
            msg_filter_key: None,
            msg_query: None,
            msg_values: Vec::new(),
            packet_cache: None,
            stream_cache: None,
            conv_cache: None,
            msg_cache: None,
            msg_detail: None,
            hex_rows: None,
            stats: None,
            show_help: false,
            help_tab: HelpTab::Shortcuts,
            logo: Some(icon::logo_texture(&cc.egui_ctx)),
            status: Status::new(StatusKind::Info, "Ready. Pick an interface and press Start, or import a capture file."),
            error: None,
            elevated: elevation::is_elevated(),
            ask_admin: true,
            close_requested: false,
            focus_frames: 3,
            app_mem: None,
            app_mem_at: None,
            mem_checked: Instant::now(),
            mem_trimmed: None,
            crash_report: None,
            reset_layout: false,
            saved_settings: Settings::default(),
            settings_changed: None,
            driver: if driver::available() { DriverSetup::Ready } else { DriverSetup::Missing },
            procs: None,
            any_process: false,
            columns: Col::ALL.to_vec(),
            find: Find::default(),
            scroll_packet_row: None,
            packet_jump_until: 0.0,
            scroll_stream_row: None,
            stream_spark: None,
            time_fmt: TimeFmt::Relative,
            color_rules: default_color_rules(),
            show_color_rules: false,
            recent: Vec::new(),
            max_packets: 0,
            autosave_dir: None,
            keylog: None,
            env_job: None,
            save_job: None,
            decrypted: HashMap::new(),
            dec_serial: 0,
            capture_buttons_w: 480.0,
        };
        let driver_ready = matches!(app.driver, DriverSetup::Ready);
        if driver_ready {
            app.refresh_devices();
        }
        // Remembered interface, promiscuous mode and capture filter; the command line wins.
        let remembered = settings::load();
        app.selected_device = remembered
            .device
            .as_ref()
            .and_then(|name| app.devices.iter().position(|d| &d.name == name))
            .unwrap_or_else(|| default_device(&app.devices));
        if let Some(p) = remembered.promisc {
            app.promisc = p;
        }
        if let Some(f) = &remembered.capture_filter {
            app.bpf = f.clone();
        }
        app.ask_admin = remembered.admin_on_start.unwrap_or(true);
        if let Some(cols) = &remembered.columns {
            app.columns = cols.iter().filter_map(|k| Col::from_key(k)).collect();
            if !app.columns.contains(&Col::Info) {
                app.columns.push(Col::Info);
            }
        }
        if let Some(t) = remembered.time_format.as_deref().and_then(|k| TimeFmt::ALL.into_iter().find(|t| t.key() == k)) {
            app.time_fmt = t;
        }
        if let Some(rules) = &remembered.color_rules {
            app.color_rules = rules.iter().filter_map(|(c, f)| Some(ColorRule::new(parse_color(c)?, f))).collect();
        }
        app.recent = remembered.recent.clone();
        app.max_packets = remembered.max_packets.unwrap_or(0);
        app.autosave_dir = remembered.autosave_dir.clone();
        if let Some(k) = remembered.keylog.clone() {
            app.load_keylog(k);
        }
        app.saved_settings = remembered;
        if let Some(b) = startup.bpf {
            app.bpf = b;
        }
        if let Some(p) = startup.promisc {
            app.promisc = p;
        }
        if let Some(dev) = &startup.device {
            if let Some(i) = app.devices.iter().position(|d| &d.name == dev) {
                app.selected_device = i;
            }
        }
        if let Some(path) = startup.file {
            app.source = SourceKind::File;
            app.file_path = path;
            if driver_ready {
                app.start_capture();
            }
        } else if startup.autostart && driver_ready {
            app.start_capture();
        }
        app.crash_report = crashed;
        app
    }

    // ───────────────────────────── driver setup ─────────────────────────────

    fn poll_driver(&mut self, ctx: &egui::Context) {
        let DriverSetup::Working { rx, step } = &mut self.driver else { return };
        ctx.request_repaint_after(Duration::from_millis(200));
        let mut done = None;
        loop {
            match rx.try_recv() {
                Ok(driver::Progress::Step(s)) => *step = s,
                Ok(driver::Progress::Done(r)) => {
                    done = Some(r);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = Some(Err("The setup stopped unexpectedly.".to_string()));
                    break;
                }
            }
        }
        match done {
            Some(Ok(())) => self.driver_ready(),
            Some(Err(e)) => self.driver = DriverSetup::Failed(e),
            None => {}
        }
    }

    /// The driver just became available: load it and list the interfaces.
    fn driver_ready(&mut self) {
        driver::use_driver_dlls();
        self.driver = DriverSetup::Ready;
        self.error = None;
        self.refresh_devices();
        let remembered = self.saved_settings.device.as_ref().and_then(|n| self.devices.iter().position(|d| &d.name == n));
        if let Some(i) = remembered {
            self.selected_device = i;
        }
        self.status = Status::new(StatusKind::Done, "Capture driver ready. Pick an interface and press Start, or import a capture file.");
    }

    /// Full-window setup screen shown until the capture driver is installed.
    fn driver_setup(&mut self, root: &mut egui::Ui) {
        #[derive(Clone, Copy)]
        enum Act {
            Install,
            Recheck,
            Exit,
        }
        let mut act = None;
        egui::CentralPanel::default().show(root, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.12).max(16.0));
                egui::Frame::default()
                    .fill(theme::CARD)
                    .stroke(egui::Stroke::new(1.0_f32, rgba(150, 130, 255, 70)))
                    .corner_radius(CornerRadius::same(16))
                    .inner_margin(egui::Margin::same(26))
                    .show(ui, |ui| {
                        ui.set_max_width(560.0);
                        ui.vertical_centered(|ui| {
                            if let Some(tex) = &self.logo {
                                ui.add(egui::Image::new((tex.id(), vec2(72.0, 72.0))));
                            }
                            ui.add_space(6.0);
                            ui.label(RichText::new("Set up packet capture").size(24.0).strong().color(theme::TEXT));
                        });
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(
                                "To see network traffic, Packetarium uses Npcap, the free packet-capture driver for Windows. \
                                 It isn't installed on this PC yet.",
                            )
                            .color(theme::TEXT),
                        );
                        ui.add_space(8.0);
                        for line in [
                            "It's downloaded from npcap.com and kept in the redist folder next to Packetarium, so it's only downloaded once.",
                            "Windows asks for administrator permission, then the installer opens. The default options are fine.",
                            "Leave \"Restrict Npcap driver access to Administrators\" unticked to capture without admin rights.",
                        ] {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("•").color(theme::ACCENT2));
                                ui.label(RichText::new(line).small().color(theme::WEAK));
                            });
                        }
                        ui.add_space(16.0);
                        match &self.driver {
                            DriverSetup::Working { step, .. } => {
                                ui.horizontal(|ui| {
                                    ui.add(egui::Spinner::new());
                                    ui.label(RichText::new(step.as_str()).color(theme::TEXT));
                                });
                                ui.add_space(10.0);
                                if ui.button("Exit").clicked() {
                                    act = Some(Act::Exit);
                                }
                            }
                            state => {
                                if let DriverSetup::Failed(e) = state {
                                    ui.label(RichText::new(e.as_str()).color(theme::BAD));
                                    ui.add_space(8.0);
                                }
                                let again = matches!(state, DriverSetup::Failed(_));
                                ui.horizontal(|ui| {
                                    let label = if again { "Try again" } else { "Download and install" };
                                    let b = IconButton::new(Icon::Import, RichText::new(label).strong().color(Color32::from_rgb(4, 20, 14))).fill(theme::GOOD);
                                    if ui.add(b).clicked() {
                                        act = Some(Act::Install);
                                    }
                                    if ui.button("Exit").clicked() {
                                        act = Some(Act::Exit);
                                    }
                                });
                                ui.add_space(10.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new("Already installed it?").small().color(theme::WEAK));
                                    if ui.link(RichText::new("Check again").small()).clicked() {
                                        act = Some(Act::Recheck);
                                    }
                                    ui.label(RichText::new("·").small().color(theme::WEAK));
                                    ui.hyperlink_to(RichText::new("Download page").small(), driver::DOWNLOAD_PAGE);
                                });
                            }
                        }
                    });
            });
        });
        match act {
            Some(Act::Install) => {
                self.driver = DriverSetup::Working { rx: driver::start_install(), step: "Starting…".into() };
            }
            Some(Act::Recheck) => {
                if driver::available() {
                    self.driver_ready();
                } else {
                    self.driver = DriverSetup::Failed("Still not found. Install it with the button above, then try again.".into());
                }
            }
            Some(Act::Exit) => self.close_requested = true,
            None => {}
        }
    }

    fn refresh_devices(&mut self) {
        let previous = self.devices.get(self.selected_device).map(|d| d.name.clone());
        match capture::list_devices() {
            Ok(d) => {
                self.devices = d;
                // Keep the same interface selected; if it's gone, pick a sensible one.
                self.selected_device = previous
                    .and_then(|name| self.devices.iter().position(|x| x.name == name))
                    .unwrap_or_else(|| default_device(&self.devices));
                if self.devices.is_empty() {
                    self.error = Some("No capture interfaces found. The capture driver may be missing, or admin rights are needed.".into());
                }
            }
            Err(e) => self.error = Some(format!("Could not list interfaces: {e}")),
        }
    }

    /// Remember the interface, promiscuous mode and capture filter. Interface and
    /// mode are written right away; the filter once typing pauses for a second.
    fn persist_settings(&mut self, ctx: &egui::Context, closing: bool) {
        let current = Settings {
            device: self.devices.get(self.selected_device).map(|d| d.name.clone()).or_else(|| self.saved_settings.device.clone()),
            promisc: Some(self.promisc),
            capture_filter: Some(self.bpf.trim().to_string()),
            admin_on_start: Some(self.ask_admin),
            columns: Some(self.columns.iter().map(|c| c.key().to_string()).collect()),
            time_format: Some(self.time_fmt.key().to_string()),
            color_rules: Some(self.color_rules.iter().map(|r| (color_hex(r.color), r.filter.clone())).collect()),
            recent: self.recent.clone(),
            max_packets: Some(self.max_packets),
            autosave_dir: self.autosave_dir.clone(),
            keylog: self.keylog.as_ref().map(|k| k.path.clone()),
        };
        if current == self.saved_settings {
            self.settings_changed = None;
            return;
        }
        // Written once things settle for a second (typing in filters), or when closing.
        let since = *self.settings_changed.get_or_insert_with(Instant::now);
        if closing || since.elapsed() >= Duration::from_secs(1) {
            if let Err(e) = settings::store(&current) {
                self.status = Status::new(StatusKind::Warn, format!("Could not save settings: {e}"));
            }
            self.saved_settings = current;
            self.settings_changed = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(1100));
        }
    }

    // ───────────────────────────── capture ─────────────────────────────

    fn clear(&mut self) {
        let packets = std::mem::take(&mut self.packets);
        let mut streams = std::mem::take(&mut self.streams);
        let stream_list = std::mem::take(&mut streams.streams);
        let decrypted = std::mem::take(&mut self.decrypted);
        free_later(move || {
            free_gradually(packets);
            free_gradually(stream_list);
            drop((streams, decrypted));
        });
        self.filtered.clear();
        self.total_bytes = 0;
        self.first_ts = None;
        self.filter_gen += 1;
        self.stream_visible.clear();
        self.visible_streams.clear();
        self.selected_packet = None;
        self.selected_stream = None;
        self.selected_msg = None;
        self.packet_cache = None;
        self.stream_cache = None;
        self.conv_cache = None;
        self.msg_cache = None;
        self.msg_detail = None;
        self.hex_rows = None;
        self.stats = None;
        self.any_process = false;
        self.find.results.clear();
        self.find.current = None;
        self.find.key = None;
        self.find.stream_hits = None;
        self.find.hit_index = None;
        self.find.packet_scroll = None;
        self.stream_spark = None;
    }

    fn start_capture(&mut self) {
        // Translate the capture filter first, so a typo doesn't throw away the current capture.
        let kernel_filter = match filter::capture_filter_to_bpf(&self.bpf) {
            Ok(b) => b,
            Err(e) => {
                self.error = Some(format!("Capture filter: {e}"));
                return;
            }
        };
        self.stop_capture();
        self.clear();
        self.error = None;
        self.popup = None;
        let res = match self.source {
            SourceKind::Device => match self.devices.get(self.selected_device) {
                Some(d) => capture::start_live(&d.name, &kernel_filter, self.promisc),
                None => Err("No interface selected".into()),
            },
            SourceKind::File => {
                if self.file_path.trim().is_empty() {
                    Err("Choose a .pcap or .pcapng file first (Browse…)".into())
                } else {
                    capture::start_file(self.file_path.trim().trim_matches('"'), &kernel_filter)
                }
            }
        };
        match res {
            Ok(h) => {
                self.status = match self.source {
                    SourceKind::Device => Status::new(
                        StatusKind::Live,
                        format!("Capturing on {}", self.devices.get(self.selected_device).map(|d| d.label()).unwrap_or_default()),
                    ),
                    SourceKind::File => Status::new(StatusKind::Busy, format!("Reading {}", h.source)),
                };
                self.active_bpf_text = self.bpf.trim().to_string();
                self.active_bpf = kernel_filter;
                self.autoscroll = true;
                self.capture = Some(h);
                if self.source == SourceKind::Device {
                    self.procs = Some(ProcessMap::start());
                } else {
                    let path = self.file_path.trim().trim_matches('"').to_string();
                    self.recent.retain(|p| *p != path);
                    self.recent.insert(0, path);
                    self.recent.truncate(10);
                }
            }
            Err(e) => {
                // Live capture usually fails for lack of rights: restart elevated and carry on there.
                let fixable = !e.starts_with("Invalid capture filter") && !e.starts_with("No interface");
                if self.source == SourceKind::Device && !self.elevated && fixable {
                    match elevation::relaunch_elevated(&self.relaunch_args(true)) {
                        Ok(()) => {
                            self.status = Status::new(StatusKind::Busy, "Restarting as Administrator…");
                            self.close_requested = true;
                        }
                        Err(why) => self.error = Some(format!("{e}\n{why}")),
                    }
                } else {
                    self.error = Some(e);
                }
            }
        }
    }

    /// Command-line arguments that reproduce the current capture settings.
    fn relaunch_args(&self, autostart: bool) -> Vec<String> {
        let mut a = Vec::new();
        if let Some(d) = self.devices.get(self.selected_device) {
            a.push(if autostart { "--capture" } else { "--device" }.to_string());
            a.push(d.name.clone());
        }
        if !self.bpf.trim().is_empty() {
            a.push("--bpf".into());
            a.push(self.bpf.trim().to_string());
        }
        if !self.promisc {
            a.push("--no-promisc".into());
        }
        a
    }

    fn stop_capture(&mut self) {
        if let Some(mut h) = self.capture.take() {
            h.stop();
            while let Ok(ev) = h.rx.try_recv() {
                if let CaptureEvent::Packet(p) = ev {
                    self.ingest(p);
                }
            }
            self.status = Status::new(StatusKind::Done, format!("Stopped · {} packets", self.packets.len()));
            self.finish_streams();
        }
    }

    fn finish_streams(&mut self) {
        self.procs = None;
        self.streams.flush_all();
        self.stream_cache = None;
        self.conv_cache = None;
        self.msg_cache = None;
        self.hex_rows = None;
    }

    fn poll_capture(&mut self) {
        let mut events = Vec::new();
        let mut disconnected = false;
        if let Some(h) = &self.capture {
            for _ in 0..EVENTS_PER_FRAME {
                match h.rx.try_recv() {
                    Ok(ev) => events.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        let mut done = disconnected;
        let got_packets = !events.is_empty();
        for ev in events {
            match ev {
                CaptureEvent::Packet(p) => {
                    if let Some(f) = self.capture.as_mut().and_then(|h| h.progress.as_mut()) {
                        f.add(p.data.len());
                    }
                    self.ingest(p)
                }
                CaptureEvent::Error(e) => {
                    self.error = Some(format!("Capture error: {e}"));
                    done = true;
                }
                CaptureEvent::Finished(msg) => {
                    self.status = Status::new(
                        StatusKind::Done,
                        format!("{msg} · {} packets, {} streams", self.packets.len(), self.streams.streams.len()),
                    );
                    done = true;
                }
            }
        }
        if got_packets {
            self.check_memory();
        }
        if done {
            self.capture = None;
            self.finish_streams();
        }
    }

    /// While packets keep coming in, drop the oldest half when the computer is
    /// running low on memory, whatever the "Keep in memory" limit says.
    fn check_memory(&mut self) {
        if self.mem_checked.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.mem_checked = Instant::now();
        // Give the freed memory time to show up before dropping more.
        let cooling = self.mem_trimmed.is_some_and(|t| t.elapsed() < Duration::from_secs(15));
        if !cooling && self.packets.len() >= 20_000 && crate::memory::low() {
            self.mem_trimmed = Some(Instant::now());
            self.trim_oldest("Low on memory");
        }
    }

    fn ingest(&mut self, mut p: ParsedPacket) {
        p.index = self.packets.len();
        if self.first_ts.is_none() {
            self.first_ts = Some(p.ts);
        }
        self.total_bytes += p.wire_len as u64;
        p.stream_id = self.streams.add(&p);
        p.tcp_note = self.streams.last_note;
        if let Some(n) = p.tcp_note {
            p.info = format!("[{n}] {}", p.info);
        }
        if let (Some(pm), Some(proto), None) = (&self.procs, p.ip_proto, &p.process) {
            p.process = pm.lookup(proto, p.src_port, p.dst_port);
        }
        if let Some(name) = &p.process {
            self.any_process = true;
            if let Some(s) = p.stream_id.and_then(|sid| self.streams.streams.get_mut(sid)) {
                if s.process.is_none() {
                    s.process = Some(name.clone());
                }
            }
        }
        // Only needed here: hand them to the name table and free them.
        for (ip, name) in p.learned.take().map(|b| *b).unwrap_or_default() {
            if self.names.entry(ip).or_default().insert(name) {
                self.names_dirty = true;
            }
        }
        let matched = self.filter.as_ref().is_none_or(|f| f.matches(&p, &self.names));
        if matched {
            self.filtered.push(p.index);
            if let Some(sid) = p.stream_id {
                mark_visible(&mut self.stream_visible, &mut self.visible_streams, sid);
            }
        }
        self.packets.push(p);
        if self.max_packets > 0 && self.packets.len() as u64 >= self.max_packets.max(1000) {
            self.trim_oldest("Memory limit");
        }
    }

    /// Memory limit reached or memory low: drop (or save) the oldest half. The
    /// rest is renumbered in place: conversations keep their state and only lose
    /// their older data, and the view keeps its filter results and selection.
    fn trim_oldest(&mut self, reason: &str) {
        let half = self.packets.len() / 2;
        let newer = self.packets.split_off(half);
        let old = std::mem::replace(&mut self.packets, newer);
        self.total_bytes = self.total_bytes.saturating_sub(old.iter().map(|p| p.wire_len as u64).sum());
        self.status = Status::new(StatusKind::Warn, format!("{reason}: dropped the oldest {half} packets"));
        // Saving and freeing the old half happen on another thread, so the window keeps going.
        match (self.autosave_dir.clone(), old.first().map(|p| (p.ts, p.linktype))) {
            (Some(dir), Some((ts, linktype))) => {
                let path = std::path::Path::new(&dir).join(format!("packetarium-{}.pcap", clock::file_stamp(ts)));
                let reason = reason.to_string();
                let (tx, rx) = std::sync::mpsc::channel();
                self.save_job = Some(rx);
                self.status = Status::new(StatusKind::Busy, format!("{reason}: saving the oldest {half} packets to {}…", path.display()));
                let _ = std::thread::Builder::new().name("save-old".into()).spawn(move || {
                    let res =
                        std::fs::File::create(&path).and_then(|f| export::write_pcap(std::io::BufWriter::new(f), linktype, old.iter()));
                    let _ = tx.send(match res {
                        Ok(n) => Ok(format!("{reason}: saved the oldest {n} packets to {}", path.display())),
                        Err(e) => Err(format!("Could not save older packets to {}: {e}", path.display())),
                    });
                    free_gradually(old);
                });
            }
            _ => free_later(move || free_gradually(old)),
        }
        self.renumber_after_drop(half);
    }

    /// The oldest `cut` packets are gone: shift every packet number and
    /// conversation id that's kept, and forget what referred to dropped ones.
    fn renumber_after_drop(&mut self, cut: usize) {
        let cutoff_ts = self.packets.first().map_or(f64::MAX, |p| p.ts);
        let (remap, gone) = self.streams.drop_before(cut, cutoff_ts);
        let new_sid = |sid: usize| remap.get(sid).copied().flatten();
        for p in &mut self.packets {
            p.index -= cut;
            p.stream_id = p.stream_id.and_then(new_sid);
        }
        let mut gone_dec = Vec::new();
        self.decrypted = std::mem::take(&mut self.decrypted)
            .into_iter()
            .filter_map(|(sid, mut d)| match new_sid(sid) {
                Some(n) => {
                    // The copy's packet numbers follow the stream's.
                    if let Some(l) = d.live.as_mut() {
                        l.copy.sync_from(&self.streams.streams[n]);
                    }
                    Some((n, d))
                }
                None => {
                    gone_dec.push(d);
                    None
                }
            })
            .collect();
        free_later(move || {
            free_gradually(gone);
            drop(gone_dec);
        });

        self.filtered.retain(|&i| i >= cut);
        for i in &mut self.filtered {
            *i -= cut;
        }
        self.filter_gen += 1;
        self.stream_visible = vec![false; self.streams.streams.len()];
        self.visible_streams.clear();
        for &i in &self.filtered {
            if let Some(sid) = self.packets[i].stream_id {
                mark_visible(&mut self.stream_visible, &mut self.visible_streams, sid);
            }
        }

        self.selected_packet = self.selected_packet.and_then(|i| i.checked_sub(cut));
        self.scroll_packet_row = None;
        self.scroll_stream_row = None;
        self.selected_stream = self.selected_stream.and_then(new_sid);
        // The conversation may have lost its older messages, so positions in it shift.
        self.selected_msg = None;
        self.packet_cache = None;
        self.stream_cache = None;
        self.conv_cache = None;
        self.msg_cache = None;
        self.msg_detail = None;
        self.msg_filter_key = None;
        self.hex_rows = None;
        self.stats = None;
        self.stream_spark = None;
        self.find.results.clear();
        self.find.current = None;
        self.find.key = None;
        self.find.stream_hits = None;
        self.find.hit_index = None;
        self.find.packet_scroll = None;
    }

    // ───────────────────────────── filtering ─────────────────────────────

    fn apply_filter(&mut self) {
        self.filter_dirty = None;
        match Filter::parse(&self.filter_text) {
            Ok(f) => {
                self.filter_error = None;
                if let Some(f) = &f {
                    for h in &f.hostnames {
                        if self.resolving.insert(h.clone()) {
                            self.pending_resolves += 1;
                            let tx = self.resolve_tx.clone();
                            let h = h.clone();
                            std::thread::spawn(move || {
                                use std::net::ToSocketAddrs;
                                let ips: Vec<IpAddr> =
                                    (h.as_str(), 0).to_socket_addrs().map(|it| it.map(|a| a.ip()).collect()).unwrap_or_default();
                                let _ = tx.send((h, ips));
                            });
                        }
                    }
                }
                self.filter = f;
                self.refilter();
            }
            Err(e) => self.filter_error = Some(e),
        }
    }

    fn set_filter(&mut self, text: String) {
        self.filter_text = text;
        self.apply_filter();
    }

    /// The text of one of the two filter boxes.
    fn filter_text_of(&self, kind: FilterKind) -> &str {
        match kind {
            FilterKind::Display => &self.filter_text,
            FilterKind::Capture => &self.bpf,
        }
    }

    fn set_filter_of(&mut self, kind: FilterKind, text: String) {
        match kind {
            FilterKind::Display => self.set_filter(text),
            FilterKind::Capture => {
                self.bpf = text;
                self.note_bpf_change();
            }
        }
    }

    /// Append a condition to a filter box with && or ||.
    fn add_clause_to(&mut self, kind: FilterKind, expr: &str, join: &str) {
        let cur = self.filter_text_of(kind).trim().to_string();
        let text = if cur.is_empty() {
            expr.to_string()
        } else if join == "&&" && (cur.contains("||") || cur.to_lowercase().contains(" or ")) {
            format!("({cur}) && {expr}")
        } else {
            format!("{cur} {join} {expr}")
        };
        self.set_filter_of(kind, text);
    }

    fn maybe_apply_live_filter(&mut self, ctx: &egui::Context) {
        if let Some(t) = self.filter_dirty {
            let elapsed = t.elapsed();
            if elapsed >= LIVE_FILTER_DELAY {
                self.apply_filter();
            } else {
                ctx.request_repaint_after(LIVE_FILTER_DELAY - elapsed);
            }
        }
    }

    fn refilter(&mut self) {
        self.filtered.clear();
        self.filter_gen += 1;
        self.visible_streams.clear();
        self.stream_visible = vec![false; self.streams.streams.len()];
        for p in &self.packets {
            if self.filter.as_ref().is_none_or(|f| f.matches(p, &self.names)) {
                self.filtered.push(p.index);
                if let Some(sid) = p.stream_id {
                    mark_visible(&mut self.stream_visible, &mut self.visible_streams, sid);
                }
            }
        }
        self.names_dirty = false;
        self.last_refilter = Instant::now();
    }

    fn poll_resolver(&mut self) {
        while let Ok((host, ips)) = self.resolve_rx.try_recv() {
            self.pending_resolves = self.pending_resolves.saturating_sub(1);
            for ip in ips {
                if self.names.entry(ip).or_default().insert(host.clone()) {
                    self.names_dirty = true;
                }
            }
        }
        let uses_names = self.filter.as_ref().is_some_and(|f| f.uses_names);
        if self.names_dirty && uses_names && self.last_refilter.elapsed() > Duration::from_millis(700) {
            self.refilter();
        } else if !uses_names {
            self.names_dirty = false;
        }
    }

    fn note_bpf_change(&mut self) {
        if self.capture.is_some() && self.bpf.trim() != self.active_bpf_text {
            self.status = Status::new(StatusKind::Info, "Capture filter changed: it applies on the next Start");
        }
    }

    fn save_filter(&mut self, kind: FilterKind, name: String, filter: String) {
        let filter = filter.trim().to_string();
        if filter.is_empty() {
            return;
        }
        if let Some(existing) = self.saved.iter_mut().find(|f| f.kind == kind && f.filter == filter) {
            if !name.is_empty() {
                existing.name = name;
            }
        } else {
            self.saved.push(SavedFilter { kind, name, filter });
        }
        self.persist_saved();
    }

    fn persist_saved(&mut self) {
        match saved::store(&self.saved) {
            Ok(()) => self.status = Status::new(StatusKind::Done, "Saved filters updated"),
            Err(e) => self.error = Some(format!("Could not save filters: {e}")),
        }
    }

    fn set_builder_target(&mut self, k: FilterKind) {
        if self.builder_target != k {
            self.builder_target = k;
            self.builder_field = 0;
            self.builder_op = 0;
            self.builder_value.clear();
        }
    }

    fn open_popup(&mut self, kind: FilterKind) {
        self.popup = Some(kind);
        self.set_builder_target(kind);
    }

    /// Translate + validate the capture filter in the background whenever its text changes.
    fn request_bpf_check(&mut self) {
        let text = self.bpf.trim().to_string();
        let done = self.bpf_check.as_ref().is_some_and(|(t, _)| *t == text);
        if done || self.bpf_pending.as_deref() == Some(text.as_str()) {
            return;
        }
        self.bpf_pending = Some(text.clone());
        let tx = self.bpf_tx.clone();
        std::thread::spawn(move || {
            let r = filter::capture_filter_to_bpf(&text).and_then(|kernel| capture::check_bpf(&kernel).map(|_| kernel));
            let _ = tx.send((text, r));
        });
    }

    fn poll_bpf_check(&mut self) {
        while let Ok((text, result)) = self.bpf_rx.try_recv() {
            if self.bpf_pending.as_deref() == Some(text.as_str()) {
                self.bpf_pending = None;
            }
            if text == self.bpf.trim() {
                self.bpf_check = Some((text, result));
            }
        }
    }

    fn names_for(&self, ip: Option<IpAddr>) -> String {
        ip.and_then(|ip| self.names.get(&ip)).map(|s| s.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default()
    }

    fn rel_time(&self, ts: f64) -> f64 {
        ts - self.first_ts.unwrap_or(ts)
    }

    // ───────────────────────────── UI: toolbar ─────────────────────────────

    /// The width the capture source controls need at least (the interface list at 200 points).
    fn source_min_w(&self) -> f32 {
        200.0 + 36.0 + 40.0 + 130.0 + 92.0 + if self.elevated { 0.0 } else { 140.0 } + 32.0
    }

    /// Interface list, refresh, Promiscuous, Options and Run as admin, in `room` points.
    fn capture_source(&mut self, ui: &mut egui::Ui, room: f32, act: &mut BarActions) {
        // Little room: the list gives up width first, then Promiscuous and Run as admin show only their icons.
        let compact = room < 640.0;
        let promisc_w = if compact { 30.0 } else { 130.0 };
        let admin_w = match (self.elevated, compact) {
            (true, _) => 0.0,
            (false, true) => 44.0,
            (false, false) => 140.0,
        };
        // Refresh button, Promiscuous, Options, Run as admin, the list's own arrow and padding, and the gaps between.
        let reserve = 40.0 + promisc_w + 92.0 + admin_w + 36.0 + 32.0;
        let w = (room - reserve).clamp(60.0, 560.0);
        let sel = self.devices.get(self.selected_device).map(|d| d.label()).unwrap_or_else(|| "(no interfaces found)".into());
        egui::ComboBox::from_id_salt("device").width(w).selected_text(sel).show_ui(ui, |ui| {
            for (i, d) in self.devices.iter().enumerate() {
                ui.selectable_value(&mut self.selected_device, i, d.label()).on_hover_text(&d.name);
            }
        });
        if ui.add(IconButton::new(Icon::Refresh, "")).on_hover_text("Refresh the interface list").clicked() {
            act.refresh = true;
        }
        ui.checkbox(&mut self.promisc, if compact { "" } else { "Promiscuous" })
            .on_hover_text("Promiscuous: also capture packets addressed to other machines on the network");
        sticky_menu(ui, "Options ▾", |ui| {
            ui.label(RichText::new("Keep in memory").strong());
            for (n, label) in [
                (0u64, "Unlimited"),
                (100_000, "100,000 packets"),
                (500_000, "500,000 packets"),
                (1_000_000, "1,000,000 packets"),
                (5_000_000, "5,000,000 packets"),
            ] {
                ui.radio_value(&mut self.max_packets, n, label);
            }
            ui.label(
                RichText::new("When the limit is reached, or the computer runs low on memory, the oldest half is dropped.")
                    .small()
                    .color(theme::WEAK),
            );
            ui.separator();
            let mut save = self.autosave_dir.is_some();
            if ui.checkbox(&mut save, "Save dropped packets to a folder (.pcap)").changed() {
                self.autosave_dir = if save {
                    rfd::FileDialog::new().set_title("Folder for older packets").pick_folder().map(|d| d.display().to_string())
                } else {
                    None
                };
                ui.close();
            }
            if let Some(d) = &self.autosave_dir {
                ui.label(RichText::new(d.as_str()).small().color(theme::WEAK));
            }
        });
        if !self.elevated
            && ui
                .button(if compact { "🛡" } else { "🛡 Run as admin" })
                .on_hover_text(
                    "Restart with Administrator rights (needed for live capture unless the capture driver \
                     allows normal users). Start does this automatically when it's needed.",
                )
                .clicked()
        {
            act.elevate = true;
        }
    }

    /// Start / Stop, Import, Recent, Export and Clear, laid out right to left.
    fn capture_buttons(&mut self, ui: &mut egui::Ui, running: bool, act: &mut BarActions) {
        if ui.add(IconButton::new(Icon::Close, "Clear")).on_hover_text("Forget all captured packets").clicked() {
            act.clear = true;
        }
        ui.add_enabled_ui(!self.filtered.is_empty(), |ui| {
            ui.menu_button("Export ▾", |ui| {
                for (kind, label) in [
                    (ExportKind::Pcap, "Shown packets as .pcap…  (Ctrl+S)"),
                    (ExportKind::PacketsCsv, "Shown packets as CSV…"),
                    (ExportKind::PacketsJson, "Shown packets as JSON (with layers)…"),
                    (ExportKind::StreamsCsv, "Shown streams as CSV…"),
                    (ExportKind::Har, "HTTP in the shown streams as HAR…"),
                ] {
                    if ui.button(label).clicked() {
                        act.export = Some(kind);
                        ui.close();
                    }
                }
            });
        });
        if !self.recent.is_empty() {
            ui.add_enabled_ui(!running, |ui| {
                ui.menu_button("Recent ▾", |ui| {
                    for path in &self.recent {
                        let name = std::path::Path::new(path).file_name().map_or(path.clone(), |n| n.to_string_lossy().into_owned());
                        if ui.button(name).on_hover_text(path).clicked() {
                            act.open_recent = Some(path.clone());
                            ui.close();
                        }
                    }
                    ui.separator();
                    if ui.button("Clear this list").clicked() {
                        self.recent.clear();
                        ui.close();
                    }
                });
            });
        }
        if ui
            .add_enabled(!running, IconButton::new(Icon::Import, "Import…"))
            .on_hover_text("Open a .pcap / .pcapng capture file (Ctrl+O, or drop a file on the window)")
            .clicked()
        {
            act.open_file = true;
        }
        ui.add_space(8.0);
        if running {
            let b = IconButton::new(Icon::Stop, RichText::new("Stop").strong().color(Color32::WHITE)).fill(with_alpha(theme::BAD, 210));
            if ui.add(b).on_hover_text("Stop capturing (Ctrl+E)").clicked() {
                act.stop = true;
            }
        } else {
            let b = IconButton::new(Icon::Play, RichText::new("Start").strong().color(Color32::from_rgb(4, 20, 14))).fill(theme::GOOD);
            if ui.add(b).on_hover_text("Start capturing on this interface (Ctrl+E)").clicked() {
                act.start = true;
            }
        }
    }

    fn toolbar(&mut self, root: &mut egui::Ui) {
        let frame = egui::Frame::side_top_panel(root.style()).inner_margin(egui::Margin::symmetric(12, 8));
        egui::Panel::top("toolbar").frame(frame).show(root, |ui| {
            let running = self.capture.is_some();
            let mut open_popup: Option<FilterKind> = None;
            let mut clear_display = false;
            let mut clear_capture = false;

            // ── CAPTURE: where packets come from ──
            // The buttons go on a row of their own when the source controls and they don't fit side by side.
            let mut act = BarActions::default();
            let full = ui.available_width() - 90.0;
            let two_rows = full < self.capture_buttons_w + self.source_min_w() + 16.0;
            ui.horizontal(|ui| {
                section_label(ui, "CAPTURE");
                ui.add_space(6.0);
                if two_rows {
                    let room = ui.available_width();
                    ui.add_enabled_ui(!running, |ui| self.capture_source(ui, room, &mut act));
                    return;
                }
                // Buttons on the right first, so the source controls can use the rest.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let right_edge = ui.max_rect().right();
                    self.capture_buttons(ui, running, &mut act);
                    self.capture_buttons_w = right_edge - ui.min_rect().left();
                    ui.add_space(8.0);
                    // Where the buttons on the right begin: the source controls end before it.
                    let right_start = ui.min_rect().left();
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let room = (right_start - ui.cursor().min.x).max(0.0);
                        ui.add_enabled_ui(!running, |ui| self.capture_source(ui, room, &mut act));
                    });
                });
            });
            if two_rows {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let right_edge = ui.max_rect().right();
                        self.capture_buttons(ui, running, &mut act);
                        self.capture_buttons_w = right_edge - ui.min_rect().left();
                    });
                });
            }
            let BarActions { refresh, start, stop, clear, elevate, open_file, export, open_recent } = act;

            // ── FILTERS: what gets captured, and what is shown ──
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                section_label(ui, "FILTERS");
                let cap_w = (ui.available_width() * 0.30).clamp(170.0, 360.0);
                ui.label(RichText::new("Capture").color(theme::WEAK));
                let bpf_text = self.bpf.trim().to_string();
                let check = self.bpf_check.as_ref().filter(|(t, _)| *t == bpf_text).map(|(_, r)| r.clone());
                let bad = matches!(check, Some(Err(_)));
                let r = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.bpf)
                            .id(egui::Id::unique(CAPTURE_FILTER_ID))
                            .hint_text("capture everything")
                            .desired_width(cap_w)
                            .font(egui::TextStyle::Monospace)
                            .text_color_opt(if bad { Some(theme::BAD) } else { None }),
                    )
                    .on_hover_text(
                        "What gets captured at all, decided before packets reach the app.\n\
                         Same syntax as the display filter, e.g. host == 10.0.0.5 && port == 443.\n\
                         Click to open the filter builder.",
                    );
                self.filter_rects[1] = r.rect;
                if r.clicked() || r.gained_focus() {
                    open_popup = Some(FilterKind::Capture);
                }
                if r.changed() {
                    self.note_bpf_change();
                }
                if !bpf_text.is_empty() {
                    match &check {
                        Some(Ok(k)) => {
                            let tip = if *k == bpf_text { "Valid capture filter".to_string() } else { format!("Valid · kernel filter: {k}") };
                            chip(ui, "✓", theme::GOOD).on_hover_text(tip);
                        }
                        Some(Err(e)) => {
                            chip(ui, "✗", theme::BAD).on_hover_text(e.clone());
                        }
                        None => {
                            chip(ui, "…", theme::WEAK);
                        }
                    }
                    if ui.small_button("✕").on_hover_text("Clear the capture filter").clicked() {
                        clear_capture = true;
                    }
                }

                ui.add_space(14.0);
                ui.label(RichText::new("Display").color(theme::WEAK));
                let w = (ui.available_width() - 150.0).max(160.0);
                let r = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_text)
                            .id(egui::Id::unique(DISPLAY_FILTER_ID))
                            .hint_text("show all packets · click to build a filter")
                            .desired_width(w)
                            .font(egui::TextStyle::Monospace)
                            .text_color_opt(if self.filter_error.is_some() { Some(theme::BAD) } else { None }),
                    )
                    .on_hover_text("Which captured packets are shown; applies as you type (Ctrl+F).\nClick to open the filter builder.");
                self.filter_rects[0] = r.rect;
                if r.clicked() || r.gained_focus() {
                    open_popup = Some(FilterKind::Display);
                }
                if r.changed() {
                    self.filter_dirty = Some(Instant::now());
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.apply_filter();
                    self.popup = None;
                }
                if let Some(e) = &self.filter_error {
                    chip(ui, "✗ not applied", theme::BAD).on_hover_text(e);
                } else if self.filter_dirty.is_some() {
                    chip(ui, "…", theme::WEAK);
                } else if self.filter.is_some() {
                    chip(ui, "✓ active", theme::GOOD);
                } else {
                    chip(ui, "showing all", theme::WEAK);
                }
                if !self.filter_text.is_empty() && ui.small_button("✕").on_hover_text("Clear the display filter").clicked() {
                    clear_display = true;
                }
            });
            if let Some(e) = &self.filter_error {
                ui.label(RichText::new(format!("Display filter: {e}")).color(theme::BAD).small());
            }

            // ── Views ──
            let mut choose_keylog = false;
            let mut setup_keylog = false;
            let mut forget_keylog = false;
            let mut empty_keylog = false;
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let pk = format!("Packets   {} / {}", self.filtered.len(), self.packets.len());
                let st = format!("Streams   {} / {}", self.visible_streams.len(), self.streams.streams.len());
                for (tab, icon, text, key) in [
                    (Tab::Packets, Icon::List, pk, "Ctrl+1"),
                    (Tab::Streams, Icon::Swap, st, "Ctrl+2"),
                    (Tab::Overview, Icon::Spark, "Overview".to_string(), "Ctrl+3"),
                ] {
                    if ui.add(IconButton::selectable(self.tab == tab, icon, RichText::new(text).size(15.0))).on_hover_text(key).clicked() {
                        self.tab = tab;
                    }
                }
                if !self.active_bpf_text.is_empty() && !self.packets.is_empty() {
                    ui.add_space(8.0);
                    chip(ui, format!("captured with: {}", self.active_bpf_text), theme::WARN).on_hover_text(format!(
                        "Kernel filter: {}\nOther traffic was never captured. Clear the capture filter and start again to capture everything.",
                        self.active_bpf
                    ));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let keys_label = match &self.keylog {
                        Some(k) => format!("HTTPS keys ({}) ▾", k.keys.len()),
                        None => "HTTPS keys ▾".to_string(),
                    };
                    ui.menu_button(keys_label, |ui| {
                        ui.set_max_width(380.0);
                        match &self.keylog {
                            Some(k) => {
                                ui.label(RichText::new("Decrypting with").strong());
                                ui.label(RichText::new(k.path.as_str()).small().color(theme::WEAK));
                                ui.label(format!("Keys for {} connections (re-read when the file changes)", k.keys.len()));
                            }
                            None => {
                                ui.label("HTTPS is encrypted. With the session keys that browsers and many apps can log, Packetarium decrypts it (TLS 1.2 / 1.3 and QUIC: HTTP/1, HTTP/2 and HTTP/3).");
                            }
                        }
                        ui.separator();
                        if ui.button("Choose a key log file…").clicked() {
                            choose_keylog = true;
                            ui.close();
                        }
                        // Not needed while browsers already log to our key file (the footer says so).
                        let browsers_logging = self.keylog.as_ref().is_some_and(|k| {
                            Self::browser_keylog_path().is_some_and(|p| p.display().to_string() == k.path)
                        });
                        if cfg!(windows)
                            && !browsers_logging
                            && ui
                                .button("Make browsers log their keys (your user)…")
                                .on_hover_text("Sets SSLKEYLOGFILE for your user and loads that file. Restart the browser afterwards.")
                                .clicked()
                        {
                            setup_keylog = true;
                            ui.close();
                        }
                        if !cfg!(windows) {
                            ui.label(
                                RichText::new("To log browser keys, start the browser with SSLKEYLOGFILE=~/sslkeys.log set, then choose that file here.")
                                    .small()
                                    .color(theme::WEAK),
                            );
                        }
                        if let Some(k) = self.keylog.as_ref().filter(|k| k.keys.len() > 0) {
                            if ui
                                .button(format!("Clear the {} logged keys", k.keys.len()))
                                .on_hover_text(
                                    "Empties the key file; the browser keeps adding keys for new connections. \
                                     Conversations already decrypted stay decrypted; others captured before this can't be decrypted any more.",
                                )
                                .clicked()
                            {
                                empty_keylog = true;
                                ui.close();
                            }
                        }
                        if self.keylog.is_some() && ui.button("Stop decrypting").clicked() {
                            forget_keylog = true;
                            ui.close();
                        }
                        ui.label(
                            RichText::new("Only connections made while keys were being logged can be decrypted. Keep the key file private: it unlocks that traffic.")
                                .small()
                                .color(theme::WEAK),
                        );
                    });
                    if self.tab != Tab::Overview
                        && ui.add(IconButton::selectable(self.find.open, Icon::Search, "Find")).on_hover_text("Find text, hex bytes or a regex (Ctrl+F)").clicked()
                    {
                        self.find.open = !self.find.open;
                        self.find.focus = self.find.open;
                    }
                    if self.tab == Tab::Packets {
                        sticky_menu(ui, "Columns ▾", |ui| {
                            ui.label(RichText::new("Time column").strong());
                            for t in TimeFmt::ALL {
                                ui.radio_value(&mut self.time_fmt, t, t.label());
                            }
                            ui.separator();
                            if ui.button("Colouring rules…").clicked() {
                                self.show_color_rules = true;
                                ui.close();
                            }
                            ui.separator();
                            ui.label(RichText::new("Columns").strong());
                            for c in Col::ALL {
                                if c == Col::Info {
                                    continue;
                                }
                                let mut on = self.columns.contains(&c);
                                if ui.checkbox(&mut on, c.title()).changed() {
                                    if on {
                                        self.columns.push(c);
                                    } else {
                                        self.columns.retain(|x| *x != c);
                                    }
                                }
                            }
                            ui.separator();
                            if ui
                                .button("Reset layout")
                                .on_hover_text("Put column widths, panel sizes and open sections back to how they were at first start")
                                .clicked()
                            {
                                self.reset_layout = true;
                                ui.close();
                            }
                        });
                    }
                });
            });
            if self.find.open && self.tab != Tab::Overview {
                self.find_bar(ui);
            }
            if choose_keylog {
                if let Some(p) = rfd::FileDialog::new().set_title("TLS key log file").add_filter("Key log", &["log", "txt", "keys"]).add_filter("All files", &["*"]).pick_file() {
                    self.load_keylog(p.display().to_string());
                }
            }
            if setup_keylog {
                self.setup_browser_keylog(ui.ctx());
            }
            if empty_keylog {
                self.empty_keylog();
            }
            if forget_keylog {
                self.stop_decrypting(ui.ctx());
            }

            if refresh {
                self.refresh_devices();
            }
            if elevate {
                match elevation::relaunch_elevated(&self.relaunch_args(false)) {
                    Ok(()) => self.close_requested = true,
                    Err(e) => self.error = Some(e),
                }
            }
            if open_file {
                self.open_file_dialog();
            }
            if start {
                // Start is always live capture; files come in through Import.
                self.source = SourceKind::Device;
                self.start_capture();
            }
            if stop {
                self.stop_capture();
            }
            if clear {
                self.clear();
            }
            if clear_capture {
                self.bpf.clear();
                self.note_bpf_change();
            }
            if clear_display {
                self.set_filter(String::new());
            }
            if let Some(k) = open_popup {
                self.open_popup(k);
            }
            if let Some(k) = export {
                self.export(k);
            }
            if let Some(path) = open_recent {
                self.open_path(path);
            }
        });
    }

    /// The builder dropdown under whichever filter box was clicked.
    fn filter_popup(&mut self, ctx: &egui::Context) {
        let Some(kind) = self.popup else { return };
        let anchor = self.filter_rects[kind_index(kind)];
        if !anchor.is_positive() {
            return;
        }
        let screen = ctx.content_rect();
        let width = anchor.width().max(640.0).min(screen.width() - 24.0);
        let x = anchor.left().min(screen.right() - width - 12.0).max(screen.left() + 12.0);
        let pos = pos2(x, anchor.bottom() + 6.0);
        let max_h = (screen.bottom() - pos.y - 48.0).max(180.0);
        let area = egui::Area::new(egui::Id::unique("filter_popup")).order(egui::Order::Foreground).fixed_pos(pos).show(ctx, |ui| {
            egui::Frame::popup(ui.style())
                .fill(rgba(14, 15, 38, 250))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(width - 28.0);
                    egui::ScrollArea::vertical().max_height(max_h).show(ui, |ui| self.builder_contents(ui, kind));
                });
        });
        let rect = area.response.rect;
        let (esc, press) =
            ctx.input(|i| (i.key_pressed(egui::Key::Escape), if i.pointer.any_pressed() { i.pointer.interact_pos() } else { None }));
        // Combo boxes / context menus inside the builder are separate popups; don't close under them.
        let child_popup = ctx.any_popup_open();
        if esc {
            self.popup = None;
        } else if let Some(p) = press {
            if !rect.contains(p) && !anchor.contains(p) && !child_popup {
                self.popup = None;
            }
        }
    }

    /// Contents of the filter builder for one filter box.
    fn builder_contents(&mut self, ui: &mut egui::Ui, kind: FilterKind) {
        let capture = kind == FilterKind::Capture;
        if self.builder_target != kind {
            self.set_builder_target(kind);
        }
        let mut add: Option<(String, &'static str)> = None;
        let mut set: Option<String> = None;
        let mut save: Option<(String, String)> = None;
        let mut delete: Option<usize> = None;
        let mut restart = false;
        let mut close = false;

        ui.horizontal(|ui| {
            ui.label(RichText::new(if capture { "Capture filter" } else { "Display filter" }).strong().size(16.0).color(theme::TEXT));
            ui.label(
                RichText::new(if capture {
                    "what gets captured at all · applied when a capture starts"
                } else {
                    "which captured packets are shown · applies as you type"
                })
                .small()
                .color(theme::WEAK),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✕").on_hover_text("Close (Esc)").clicked() {
                    close = true;
                }
            });
        });
        if capture {
            let text = self.bpf.trim();
            match &self.bpf_check {
                Some((t, Ok(k))) if t == text && !k.is_empty() && k != t => {
                    ui.label(RichText::new(format!("kernel filter: {k}")).small().monospace().color(theme::ACCENT2));
                }
                Some((t, Err(e))) if t == text => {
                    ui.label(RichText::new(e).small().color(theme::BAD));
                }
                _ => {}
            }
            if self.capture.is_some() && self.bpf.trim() != self.active_bpf_text {
                ui.horizontal(|ui| {
                    chip(ui, "changes apply on the next Start", theme::WARN);
                    if ui
                        .button("↻ Restart capture now")
                        .on_hover_text("Stops this capture, clears its packets and starts again with the new filter")
                        .clicked()
                    {
                        restart = true;
                    }
                });
            }
        }

        // Saved filters of this kind.
        section(ui, "SAVED FILTERS");
        let saved_here: Vec<(usize, SavedFilter)> =
            self.saved.iter().enumerate().filter(|(_, f)| f.kind == kind).map(|(i, f)| (i, f.clone())).collect();
        ui.horizontal_wrapped(|ui| {
            if saved_here.is_empty() {
                ui.label(RichText::new("None yet. Use \"Save this filter\" at the bottom to keep one.").small().color(theme::WEAK));
            }
            for (i, f) in &saved_here {
                if chip(ui, f.label(), theme::GOOD).on_hover_text(format!("{}\nclick to use it", f.filter)).clicked() {
                    set = Some(f.filter.clone());
                }
                if ui.small_button("✕").on_hover_text(format!("Delete \"{}\"", f.label())).clicked() {
                    delete = Some(*i);
                }
            }
        });

        // Field / operator / value.
        section(ui, "ADD A CONDITION");
        ui.horizontal_wrapped(|ui| {
            let fields: Vec<&(&str, &str, &[&str], &str, bool)> = BUILDER_FIELDS.iter().filter(|f| !capture || f.4).collect();
            let idx = self.builder_field.min(fields.len() - 1);
            let (fname, fdesc, all_ops, hint, _) = *fields[idx];
            let ops: Vec<&str> = all_ops.iter().copied().filter(|o| !capture || !matches!(*o, "contains" | "~")).collect();
            egui::ComboBox::from_id_salt(("builder_field", capture))
                .selected_text(fname)
                .width(110.0)
                .show_ui(ui, |ui| {
                    for (i, (n, d, _, _, _)) in fields.iter().enumerate() {
                        if ui.selectable_value(&mut self.builder_field, i, format!("{n}   — {d}")).changed() {
                            self.builder_op = 0;
                        }
                    }
                })
                .response
                .on_hover_text(fdesc);
            let op_idx = self.builder_op.min(ops.len() - 1);
            egui::ComboBox::from_id_salt(("builder_op", capture)).selected_text(ops[op_idx]).width(80.0).show_ui(ui, |ui| {
                for (i, o) in ops.iter().enumerate() {
                    ui.selectable_value(&mut self.builder_op, i, *o);
                }
            });
            let resp = ui.add(egui::TextEdit::singleline(&mut self.builder_value).hint_text(hint).desired_width(240.0));
            let value = self.builder_value.trim();
            let expr = if value.is_empty() {
                String::new()
            } else {
                let v = if matches!(fname, "payload" | "info" | "process") && !(value.starts_with("0x") || value.starts_with('"')) {
                    format!("\"{}\"", value.replace('"', "\\\""))
                } else {
                    value.to_string()
                };
                if fname == "tcp problem" {
                    // These are bare words in the filter language: "reset", "!reset".
                    let word = if value.eq_ignore_ascii_case("any") { "tcp.problem".to_string() } else { value.to_ascii_lowercase() };
                    if ops[op_idx] == "is" {
                        word
                    } else {
                        format!("!{word}")
                    }
                } else {
                    format!("{fname} {} {v}", ops[op_idx])
                }
            };
            let ready = !expr.is_empty();
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_enabled_ui(ready, |ui| {
                if ui.button("+ and").on_hover_text("Both conditions must match (Enter)").clicked() || (enter && ready) {
                    add = Some((expr.clone(), "&&"));
                }
                if ui.button("+ or").on_hover_text("Either condition may match").clicked() {
                    add = Some((expr.clone(), "||"));
                }
                if ui.button("+ and not").on_hover_text("Exclude what matches this condition").clicked() {
                    add = Some((format!("!({expr})"), "&&"));
                }
            });
        });

        section(ui, "QUICK PICKS");
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Protocols").color(theme::WEAK));
            let list: &[&str] = if capture { CAPTURE_PROTOS } else { QUICK_PROTOS };
            for p in list {
                if chip(ui, *p, theme::proto_color(p)).on_hover_text(format!("+ and {p}")).clicked() {
                    add = Some((p.to_string(), "&&"));
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Local network").color(theme::WEAK));
            for p in LOCAL_PROTOS {
                if chip(ui, *p, theme::proto_color(p)).on_hover_text(format!("+ and {p}")).clicked() {
                    add = Some((p.to_string(), "&&"));
                }
            }
        });
        if !capture {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("TCP problems").color(theme::WEAK));
                for (word, desc) in [
                    ("tcp.problem", "any of these"),
                    ("retransmission", "data sent again (any kind)"),
                    ("fast_retransmission", "resent quickly after duplicate ACKs"),
                    ("spurious_retransmission", "resent although it had already arrived"),
                    ("out_of_order", "data arrived out of order"),
                    ("duplicate_ack", "the receiver asked again for missing data"),
                    ("zero_window", "the receiver's buffer is full"),
                    ("reset", "the connection was aborted"),
                ] {
                    if chip(ui, word, theme::WARN).on_hover_text(format!("{desc} · + and {word}")).clicked() {
                        add = Some((word.to_string(), "&&"));
                    }
                }
            });
            // Programs with the most traffic (known during live captures).
            let mut by_program: HashMap<&str, u64> = HashMap::new();
            for s in &self.streams.streams {
                if let Some(p) = &s.process {
                    *by_program.entry(p.as_ref()).or_default() += s.bytes_client + s.bytes_server;
                }
            }
            let mut programs: Vec<(&str, u64)> = by_program.into_iter().collect();
            programs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Busiest programs").color(theme::WEAK));
                if programs.is_empty() {
                    ui.label(RichText::new("shown during a live capture").small().color(theme::WEAK));
                }
                for (name, bytes) in programs.into_iter().take(8) {
                    let expr = format!("process == \"{}\"", name.replace('"', "\\\""));
                    if chip(ui, name, theme::ACCENT2).on_hover_text(format!("{} · + and {expr}", human_bytes(bytes))).clicked() {
                        add = Some((expr, "&&"));
                    }
                }
            });
        }
        // Busiest servers (by bytes), so you can click one instead of typing it.
        let mut top: Vec<(u64, String, IpAddr)> = self
            .streams
            .streams
            .iter()
            .map(|s| {
                let name = self.names.get(&s.server.0).and_then(|n| n.iter().next().cloned());
                (s.bytes_client + s.bytes_server, name.unwrap_or_else(|| s.server.0.to_string()), s.server.0)
            })
            .collect();
        top.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut seen = HashSet::new();
        let hosts: Vec<(u64, String, IpAddr)> = top.into_iter().filter(|(_, h, _)| seen.insert(h.clone())).take(8).collect();
        if !hosts.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Busiest hosts").color(theme::WEAK));
                for (bytes, label, ip) in hosts {
                    // Names are resolved when a capture starts; an IP is more reliable there.
                    let expr = if capture { format!("host == {ip}") } else { format!("host == {label}") };
                    if chip(ui, &label, theme::ACCENT2).on_hover_text(format!("{} · + and {expr}", human_bytes(bytes))).clicked() {
                        add = Some((expr, "&&"));
                    }
                }
            });
        }

        section(ui, "EXAMPLES");
        ui.horizontal_wrapped(|ui| {
            let examples: &[(&str, &str)] = if capture { CAPTURE_EXAMPLES } else { EXAMPLES };
            for (ex, desc) in examples {
                let r = chip(ui, *ex, theme::ACCENT).on_hover_text(format!("{desc}\nclick to use · right-click to save"));
                if r.clicked() {
                    set = Some(ex.to_string());
                }
                r.context_menu(|ui| {
                    if ui.button("★ Save to my filters").clicked() {
                        save = Some((desc.to_string(), ex.to_string()));
                        ui.close();
                    }
                });
            }
        });

        ui.add_space(6.0);
        ui.separator();
        ui.horizontal(|ui| {
            let cur = self.filter_text_of(kind).trim().to_string();
            ui.label(RichText::new("Save this filter as").color(theme::WEAK));
            ui.add(egui::TextEdit::singleline(&mut self.save_name).hint_text("name (optional)").desired_width(200.0));
            if ui
                .add_enabled(!cur.is_empty(), egui::Button::new("★ Save"))
                .on_hover_text("Keep the current filter in your saved filters")
                .clicked()
            {
                save = Some((self.save_name.trim().to_string(), cur));
            }
        });
        let help = if capture {
            "Supports addresses, ports, protocols (tcp, udp, dns, icmp, arp, ipv6) and length. \
             Raw BPF such as net 10.0.0.0/8 also works. Press F1 for the full cheat sheet."
        } else {
            "Combine with && (and), || (or), ! (not) and parentheses. Right-click a packet or stream to filter by it. F1: cheat sheet."
        };
        ui.label(RichText::new(help).small().color(theme::WEAK));

        if close {
            self.popup = None;
        }
        if let Some((e, join)) = add {
            self.add_clause_to(kind, &e, join);
            self.builder_value.clear();
        }
        if let Some(f) = set {
            self.set_filter_of(kind, f);
        }
        if let Some((name, f)) = save {
            self.save_filter(kind, name, f);
            self.save_name.clear();
        }
        if let Some(i) = delete {
            self.saved.remove(i);
            self.persist_saved();
        }
        if restart {
            self.start_capture();
        }
    }

    fn status_bar(&mut self, root: &mut egui::Ui) {
        let frame = egui::Frame::side_top_panel(root.style()).inner_margin(egui::Margin::symmetric(12, 4));
        egui::Panel::bottom("status").frame(frame).show(root, |ui| {
            if let Some(e) = self.error.clone() {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                    icons::paint(ui.painter(), Icon::Close, rect, theme::BAD);
                    ui.label(RichText::new(e).color(theme::BAD));
                    if ui.small_button("dismiss").clicked() {
                        self.error = None;
                    }
                });
            }
            if self.app_mem_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                self.app_mem = crate::memory::app_usage().map(|m| (m, crate::memory::low()));
                self.app_mem_at = Some(Instant::now());
            }
            ui.horizontal(|ui| {
                if let Some(f) = self.capture.as_ref().and_then(|h| h.progress.as_ref()) {
                    let f = f.fraction();
                    ui.add(egui::ProgressBar::new(f).desired_width(150.0).text(format!("Loading {:.0}%", f * 100.0)))
                        .on_hover_text("How much of the file has been read");
                }
                // Badges on the right show what stays switched on; the message on the left
                // is the latest event and gets replaced.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    chip(ui, format!("{} packets", self.packets.len()), theme::TEXT);
                    chip(ui, human_bytes(self.total_bytes), theme::ACCENT2);
                    chip(ui, format!("{} hostnames", self.names.values().map(|s| s.len()).sum::<usize>()), theme::ACCENT);
                    if let Some((used, low)) = self.app_mem {
                        let mut tip = "Memory Packetarium is using now.".to_string();
                        if low {
                            tip.push_str("\n\nThe computer is low on memory: the oldest half of the packets is dropped while capturing.");
                        } else {
                            tip.push_str("\n\nIf the computer runs low on memory, the oldest half of the packets is dropped.");
                        }
                        tip.push_str(" Set a fixed limit under Options ▾ → Keep in memory.");
                        chip(ui, format!("RAM {}", human_bytes(used)), if low { theme::WARN } else { theme::TEXT }).on_hover_text(tip);
                    }
                    if self.elevated && cfg!(windows) {
                        chip(ui, "🛡 admin", theme::GOOD).on_hover_text("Running with Administrator rights");
                    }
                    if let Some(k) = &self.keylog {
                        let browsers = Self::browser_keylog_path().is_some_and(|p| p.display().to_string() == k.path);
                        let n = k.keys.len();
                        let (text, how) = if browsers {
                            (
                                format!("🔑 browser keys · {n}"),
                                "Browsers started after this was turned on write their HTTPS keys here. Restart the browser if its traffic isn't decrypted.",
                            )
                        } else {
                            (format!("🔑 HTTPS keys · {n}"), "The file is re-read whenever it changes.")
                        };
                        chip(ui, text, theme::GOOD).on_hover_text(format!(
                            "Decrypting HTTPS with {n} session keys from\n{}\n\n{how}\n\nTurn it off under HTTPS keys ▾ → Stop decrypting.",
                            k.path
                        ));
                    }
                    if self.max_packets > 0 {
                        let saving = self.autosave_dir.is_some();
                        let text = format!("keeps {} packets{}", compact_count(self.max_packets), if saving { " · 💾" } else { "" });
                        let mut tip = format!(
                            "Only the newest {} packets stay in memory; when the limit is reached, the oldest half is dropped.",
                            self.max_packets
                        );
                        if let Some(d) = &self.autosave_dir {
                            tip.push_str(&format!("\n\nDropped packets are saved as .pcap files in\n{d}"));
                        }
                        tip.push_str("\n\nChange it under Options ▾.");
                        chip(ui, text, theme::WARN).on_hover_text(tip);
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        // Work under way shows as such only while it still is.
                        let working = self.capture.is_some() || self.env_job.is_some() || self.save_job.is_some();
                        let kind = match self.status.kind {
                            StatusKind::Busy | StatusKind::Live if !working => StatusKind::Info,
                            k => k,
                        };
                        status_icon(ui, kind);
                        ui.add(egui::Label::new(RichText::new(&self.status.text).color(theme::WEAK)).truncate())
                            .on_hover_text(self.status.text.as_str());
                    });
                });
            });
        });
    }

    // ───────────────────────────── UI: welcome / overview / help ─────────────────────────────

    fn welcome(&mut self, root: &mut egui::Ui) {
        let mut start = false;
        let mut open = false;
        egui::CentralPanel::default().show(root, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.10).max(16.0));
                if let Some(tex) = &self.logo {
                    ui.add(egui::Image::new((tex.id(), vec2(96.0, 96.0))));
                }
                ui.add_space(6.0);
                ui.label(RichText::new(crate::APP_NAME).size(30.0).strong().color(theme::TEXT));
                ui.label(
                    RichText::new("See what's happening on your network: packets, conversations and the data inside them.")
                        .color(theme::WEAK),
                );
                ui.add_space(20.0);
                egui::Frame::default().fill(theme::CARD).corner_radius(CornerRadius::same(14)).inner_margin(egui::Margin::same(18)).show(
                    ui,
                    |ui| {
                        ui.set_max_width(600.0);
                        ui.vertical(|ui| {
                            step(ui, "1", "Pick where packets come from", "a network interface, or a capture file");
                            step(ui, "2", "Optionally narrow it down", "click a filter box to build a filter, no syntax needed");
                            step(ui, "3", "Start and explore", "click packets, follow conversations, read the decoded data");
                        });
                        ui.add_space(12.0);
                        ui.horizontal_wrapped(|ui| {
                            if let Some(d) = self.devices.get(self.selected_device) {
                                let text = format!("Capture on {}", short(&d.label(), 42));
                                let b = IconButton::new(Icon::Play, RichText::new(text).strong().color(Color32::from_rgb(4, 20, 14)))
                                    .fill(theme::GOOD);
                                if ui.add(b).clicked() {
                                    start = true;
                                }
                            }
                            if ui.add(IconButton::new(Icon::Import, "Import a capture file…")).clicked() {
                                open = true;
                            }
                        });
                    },
                );
                ui.add_space(14.0);
                ui.label(RichText::new("Press F1 any time for keyboard shortcuts and the filter cheat sheet.").small().color(theme::WEAK));
            });
        });
        if start {
            self.source = SourceKind::Device;
            self.start_capture();
        }
        if open {
            self.open_file_dialog();
        }
    }

    fn ensure_stats(&mut self) {
        let key = (self.filter_gen, self.filtered.len(), self.visible_streams.len());
        if let Some(c) = &self.stats {
            if c.key == key || (self.capture.is_some() && c.built_at.elapsed() < Duration::from_secs(1)) {
                return;
            }
        }
        let stats = overview::compute(&self.packets, &self.filtered, &self.streams, &self.visible_streams);
        self.stats = Some(StatsCache { key, built_at: Instant::now(), stats });
    }

    fn overview_view(&mut self, root: &mut egui::Ui) {
        self.ensure_stats();
        let mut new_filter: Option<String> = None;
        let mut open: Option<usize> = None;
        let first_ts = self.first_ts.unwrap_or(0.0);
        egui::CentralPanel::default().show(root, |ui| {
            let Some(c) = &self.stats else { return };
            let st = &c.stats;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if st.packets == 0 {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("Nothing to summarise yet, or no packets match the display filter.").color(theme::WEAK));
                    });
                    return;
                }
                let dur = st.duration();
                ui.horizontal_wrapped(|ui| {
                    stat_card(ui, "Packets", &st.packets.to_string());
                    stat_card(ui, "Data", &human_bytes(st.bytes));
                    stat_card(ui, "Duration", &format_duration(dur));
                    let rate = if dur > 0.0 { format!("{}/s", human_bytes((st.bytes as f64 / dur) as u64)) } else { "–".into() };
                    stat_card(ui, "Average rate", &rate);
                    stat_card(ui, "Conversations", &self.visible_streams.len().to_string());
                    stat_card(ui, "Hosts", &st.host_count.to_string());
                });
                ui.add_space(10.0);
                card(ui, "Traffic over time", |ui| timeline(ui, st, first_ts));
                ui.add_space(10.0);
                ui.columns(2, |cols| {
                    card(&mut cols[0], "Protocols", |ui| {
                        let max = st.protos.first().map_or(1, |p| p.2).max(1);
                        for (p, n, b) in st.protos.iter().take(12) {
                            let r = bar_row(
                                ui,
                                &p.to_ascii_uppercase(),
                                *b as f32 / max as f32,
                                &format!("{} · {n} pkts", human_bytes(*b)),
                                theme::proto_color(p),
                            );
                            if r.on_hover_text(format!("Click to show only {p}")).clicked() {
                                new_filter = Some(p.to_string());
                            }
                        }
                    });
                    card(&mut cols[1], "Top hosts", |ui| {
                        let max = st.hosts.first().map_or(1, |h| h.1).max(1);
                        for (hi, (ip, b, n)) in st.hosts.iter().enumerate() {
                            let name = self.names_for(Some(*ip));
                            let label = if name.is_empty() { ip.to_string() } else { format!("{name}  ({ip})") };
                            // The sparkline sits 200–290 points from the right end, when there's room for it.
                            let spark = st.host_series.get(hi).is_some() && ui.available_width() - 290.0 > 160.0;
                            let r = bar_row_keep(
                                ui,
                                &label,
                                *b as f32 / max as f32,
                                &format!("{} · {n} pkts", human_bytes(*b)),
                                theme::ACCENT2,
                                if spark { 298.0 } else { 0.0 },
                            );
                            if let Some(series) = st.host_series.get(hi) {
                                let area = Rect::from_min_size(
                                    pos2(r.rect.right() - 290.0, r.rect.top() + 3.0),
                                    vec2(90.0, r.rect.height() - 6.0),
                                );
                                if area.left() > r.rect.left() + 160.0 {
                                    sparkline(ui.painter(), area, &[(series.as_slice(), theme::ACCENT2)]);
                                }
                            }
                            if r.on_hover_text(format!("Click to filter: host == {ip}")).clicked() {
                                new_filter = Some(format!("host == {ip}"));
                            }
                        }
                    });
                });
                if !st.programs.is_empty() || !st.problems.is_empty() {
                    ui.add_space(10.0);
                    ui.columns(2, |cols| {
                        card(&mut cols[0], "Programs", |ui| {
                            if st.programs.is_empty() {
                                ui.label(RichText::new("Programs are known for live captures.").color(theme::WEAK));
                            }
                            let max = st.programs.first().map_or(1, |p| p.1).max(1);
                            for (name, b, n) in &st.programs {
                                let r =
                                    bar_row(ui, name, *b as f32 / max as f32, &format!("{} · {n} pkts", human_bytes(*b)), theme::ACCENT2);
                                if r.on_hover_text(format!("Click to filter: process == {name}")).clicked() {
                                    new_filter = Some(format!("process == \"{name}\""));
                                }
                            }
                        });
                        card(&mut cols[1], "TCP problems", |ui| {
                            if st.problems.is_empty() {
                                ui.label(RichText::new("No retransmissions, resets or zero windows.").color(theme::GOOD));
                            }
                            let max = st.problems.first().map_or(1, |p| p.1).max(1);
                            for (note, n) in &st.problems {
                                let word = TCP_NOTES.iter().find(|(_, v)| v == note).map_or("tcp.problem", |(k, _)| *k);
                                let r = bar_row(ui, note, *n as f32 / max as f32, &format!("{n} pkts"), theme::WARN);
                                if r.on_hover_text(format!("Click to filter: {word}")).clicked() {
                                    new_filter = Some(word.to_string());
                                }
                            }
                        });
                    });
                }
                ui.add_space(10.0);
                card(ui, "Biggest conversations", |ui| {
                    let max = st.streams.first().map_or(1, |s| s.1).max(1);
                    for (sid, b) in &st.streams {
                        let s = &self.streams.streams[*sid];
                        let n = self.names_for(Some(s.server.0));
                        let server = if n.is_empty() { s.server_label() } else { format!("{n} ({})", s.server_label()) };
                        let kind = s.app.unwrap_or(s.proto_name()).to_ascii_uppercase();
                        let label = format!("#{sid}  {kind}  {}  →  {server}", s.client_label());
                        let r = bar_row(ui, &label, *b as f32 / max as f32, &human_bytes(*b), theme::proto_color(s.app.unwrap_or("tcp")));
                        if r.on_hover_text("Click to open this conversation").clicked() {
                            open = Some(*sid);
                        }
                    }
                });
            });
        });
        if let Some(f) = new_filter {
            self.set_filter(f);
            self.tab = Tab::Packets;
        }
        if let Some(sid) = open {
            self.open_stream(sid);
        }
    }

    /// The app crashed last time: say so once, with the report one click away.
    fn crash_notice(&mut self, ctx: &egui::Context) {
        let Some(report) = self.crash_report.clone() else { return };
        let dump = crate::crash::previous_dump(&report);
        let mut close = false;
        // Same look as the help window.
        let frame = egui::Frame::window(&ctx.global_style())
            .fill(rgba(14, 15, 36, 248))
            .stroke(egui::Stroke::new(1.0_f32, with_alpha(theme::ACCENT, 110)))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(egui::Margin::same(24));
        let modal = egui::Modal::new(egui::Id::unique("crash_notice")).frame(frame).show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.label(RichText::new("Packetarium closed unexpectedly last time").strong().size(16.0).color(theme::BAD));
            ui.add_space(8.0);
            ui.label("A report was saved. Please attach it to a bug report so the problem can be fixed:");
            ui.add_space(4.0);
            ui.label(RichText::new(report.display().to_string()).monospace().color(theme::WEAK));
            if dump.exists() {
                ui.label(RichText::new(dump.display().to_string()).monospace().color(theme::WEAK));
            }
            ui.add_space(14.0);
            // Buttons on the right, the usual place for a dialog's buttons.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Dismiss").clicked() {
                    close = true;
                }
                if ui.button("Open folder").clicked() {
                    crate::crash::show_in_folder(&report);
                    close = true;
                }
            });
        });
        if close || modal.should_close() {
            self.crash_report = None;
        }
    }

    fn help_window(&mut self, ctx: &egui::Context) {
        if !self.show_help {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && ctx.memory(|m| m.focused().is_none()) {
            self.show_help = false;
            return;
        }
        let screen = ctx.content_rect();
        let size = vec2(780.0_f32.min(screen.width() - 40.0), 580.0_f32.min(screen.height() - 70.0));
        let frame = egui::Frame::window(&ctx.global_style())
            .fill(rgba(14, 15, 36, 248))
            .stroke(egui::Stroke::new(1.0_f32, with_alpha(theme::ACCENT, 110)))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(egui::Margin::same(0));
        let mut close = false;
        let mut apply: Option<String> = None;
        let mut open_colors = false;
        egui::Window::new("Help")
            .title_bar(false)
            .frame(frame)
            .resizable(false)
            .collapsible(false)
            .fixed_size(size)
            .pivot(egui::Align2::CENTER_CENTER)
            .default_pos(screen.center())
            .show(ctx, |ui| {
                ui.set_width(size.x);
                // Header
                let (head, _) = ui.allocate_exact_size(vec2(size.x, 66.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(head, CornerRadius { nw: 16, ne: 16, sw: 0, se: 0 }, with_alpha(theme::ACCENT, 34));
                p.line_segment([head.left_bottom(), head.right_bottom()], egui::Stroke::new(1.0_f32, with_alpha(theme::ACCENT, 70)));
                let mut x = head.left() + 20.0;
                if let Some(tex) = &self.logo {
                    let r = Rect::from_center_size(pos2(x + 18.0, head.center().y), vec2(36.0, 36.0));
                    egui::Image::new((tex.id(), r.size())).paint_at(ui, r);
                    x += 48.0;
                }
                p.text(pos2(x, head.center().y - 9.0), Align2::LEFT_CENTER, "Help", FontId::proportional(21.0), theme::TEXT);
                p.text(
                    pos2(x, head.center().y + 12.0),
                    Align2::LEFT_CENTER,
                    format!("Packetarium {} · shortcuts, filters and tips", env!("CARGO_PKG_VERSION")),
                    FontId::proportional(12.5),
                    theme::WEAK,
                );
                let close_rect = Rect::from_center_size(pos2(head.right() - 30.0, head.center().y), vec2(32.0, 32.0));
                if ui.put(close_rect, IconButton::new(Icon::Close, "")).on_hover_text("Close (Esc / F1)").clicked() {
                    close = true;
                }
                // Tabs
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    ui.add_space(16.0);
                    for (tab, label) in [
                        (HelpTab::Shortcuts, "Shortcuts"),
                        (HelpTab::Filters, "Filters"),
                        (HelpTab::Tips, "Tips"),
                        (HelpTab::Settings, "Settings"),
                    ] {
                        if ui.selectable_label(self.help_tab == tab, RichText::new(label).size(15.0)).clicked() {
                            self.help_tab = tab;
                        }
                    }
                });
                ui.add_space(8.0);
                egui::Frame::default().inner_margin(egui::Margin::symmetric(18, 8)).show(ui, |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(size.y - 66.0 - 64.0 - 34.0).show(ui, |ui| match self.help_tab {
                        HelpTab::Shortcuts => {
                            ui.columns(2, |cols| {
                                for (gi, (title, items)) in SHORTCUT_GROUPS.iter().enumerate() {
                                    let col = &mut cols[if gi == 2 { 1 } else { 0 }];
                                    card(col, title, |ui| {
                                        for (keys, what) in items.iter() {
                                            ui.horizontal(|ui| {
                                                ui.allocate_ui_with_layout(vec2(112.0, 26.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                                    ui.spacing_mut().item_spacing.x = 3.0;
                                                    key_combo(ui, keys);
                                                });
                                                ui.label(RichText::new(*what).color(theme::TEXT));
                                            });
                                        }
                                    });
                                    col.add_space(10.0);
                                }
                                card(&mut cols[1], "Mouse", |ui| {
                                    for (gesture, what) in MOUSE_ACTIONS {
                                        ui.label(RichText::new(*gesture).strong().color(theme::ACCENT2));
                                        ui.label(RichText::new(*what).color(theme::WEAK));
                                        ui.add_space(4.0);
                                    }
                                });
                            });
                        }
                        HelpTab::Filters => {
                            ui.label(
                                RichText::new(
                                    "Both filter boxes use this syntax. Click an example to use it as the display filter. \
                                     The capture filter handles addresses, ports, tcp / udp / icmp / arp / ipv6 and length.",
                                )
                                .color(theme::WEAK),
                            );
                            ui.add_space(8.0);
                            for (title, items) in FILTER_GROUPS {
                                card(ui, title, |ui| {
                                    egui::Grid::new(("filters", *title)).num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
                                        for (example, meaning, usable) in items.iter() {
                                            let chip = egui::Button::new(RichText::new(*example).monospace().color(theme::JSON_STR))
                                                .fill(rgba(255, 255, 255, 10))
                                                .stroke(egui::Stroke::new(1.0_f32, rgba(255, 255, 255, 24)))
                                                .corner_radius(CornerRadius::same(6));
                                            let r = ui.add_enabled(true, chip);
                                            if *usable {
                                                if r.on_hover_text("Use as the display filter").clicked() {
                                                    apply = Some(example.to_string());
                                                }
                                            } else if r.on_hover_text("Click to try (edit it in the filter box)").clicked() {
                                                apply = Some(example.to_string());
                                            }
                                            ui.label(RichText::new(*meaning).color(theme::TEXT));
                                            ui.end_row();
                                        }
                                    });
                                });
                                ui.add_space(10.0);
                            }
                        }
                        HelpTab::Tips => {
                            for (title, tip) in [
                                ("Filter builder", "Click a filter box to open its builder: saved filters, conditions, quick picks and examples."),
                                ("Host names", "Names are learned from DNS answers, TLS / QUIC server names and HTTP Host headers, so host == example.com works."),
                                ("Messages", "Streams → Messages splits custom protocols and WebSocket / HTTP/2 traffic into messages and shows JSON, Protobuf, MessagePack and more as a tree."),
                                ("HTTPS", "Encrypted traffic shows only its handshake, unless you load a key log under HTTPS keys ▾; then it's decrypted."),
                                ("JSON queries", "In Streams → Messages, a search starting with \".\" is a jq-style query: .user.id, .items[].price, .items[] | select(.price > 10). It lists the messages with a result and shows the values."),
                                ("HAR files", "Export ▾ → HTTP as HAR (or Save ▾ on a conversation) writes the HTTP requests and responses for browser developer tools, Postman or Fiddler. Decrypted HTTPS, HTTP/2 and HTTP/3 included."),
                                ("TCP health", "Retransmissions, resets and zero windows are marked in amber; filter them with tcp.problem."),
                                ("Programs", "During a live capture each connection is matched to its program; see the Program column and the Overview."),
                                ("Long captures", "Capture Options ▾ can keep only the newest packets in memory and save older ones to files."),
                            ] {
                                egui::Frame::default()
                                    .fill(theme::CARD)
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(egui::Margin::symmetric(14, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(RichText::new(title).strong().color(theme::ACCENT2));
                                        ui.label(RichText::new(tip).color(theme::TEXT));
                                    });
                                ui.add_space(8.0);
                            }
                        }
                        HelpTab::Settings => {
                            card(ui, "Startup", |ui| {
                                if cfg!(windows) {
                                    ui.checkbox(&mut self.ask_admin, "Ask for administrator rights when Packetarium starts")
                                        .on_hover_text("Live capture usually needs them. If you decline the Windows prompt, the app runs without them.");
                                } else {
                                    ui.label(RichText::new("Live capture needs capture rights; see the README for your system.").color(theme::WEAK));
                                }
                            });
                            ui.add_space(10.0);
                            if cfg!(windows) {
                                card(ui, "Capture files", |ui| {
                                    ui.label(RichText::new("Open .pcap / .pcapng / .cap files with a double-click or Open with.").color(theme::WEAK));
                                    if ui.button("Open capture files with Packetarium").on_hover_text("Only for your user").clicked() {
                                        match assoc::register_file_types() {
                                            Ok(m) => self.status = Status::new(StatusKind::Done, m),
                                            Err(e) => self.error = Some(e),
                                        }
                                    }
                                });
                                ui.add_space(10.0);
                            }
                            card(ui, "Packet list", |ui| {
                                ui.label(RichText::new("Columns and the time format are under Columns ▾ on the Packets tab.").color(theme::WEAK));
                                if ui.button("Colouring rules…").clicked() {
                                    open_colors = true;
                                }
                            });
                            ui.add_space(10.0);
                            card(ui, "Where settings are kept", |ui| {
                                let dir = crate::saved::config_base().map(|b| b.join("Packetarium").display().to_string()).unwrap_or_else(|| "unknown".into());
                                ui.label(RichText::new(dir).monospace().color(theme::TEXT));
                                ui.label(RichText::new("settings.txt and filters.txt are plain text you can edit or copy.").small().color(theme::WEAK));
                            });
                        }
                    });
                });
                // Footer
                ui.horizontal(|ui| {
                    ui.add_space(20.0);
                    ui.label(RichText::new("Press F1 anytime to open this help.").small().color(theme::WEAK));
                });
                ui.add_space(8.0);
            });
        if close {
            self.show_help = false;
        }
        if open_colors {
            self.show_color_rules = true;
            self.show_help = false;
        }
        if let Some(f) = apply {
            self.set_filter(f);
            self.tab = Tab::Packets;
            self.show_help = false;
        }
    }

    // ───────────────────────────── files ─────────────────────────────

    fn open_file_dialog(&mut self) {
        let picked = rfd::FileDialog::new()
            .set_title("Open a capture file")
            .add_filter("Packet captures", &["pcap", "pcapng", "cap"])
            .add_filter("All files", &["*"])
            .pick_file();
        if let Some(p) = picked {
            self.open_path(p.display().to_string());
        }
    }

    fn export_visible(&mut self) {
        self.export(ExportKind::Pcap);
    }

    fn export(&mut self, kind: ExportKind) {
        if kind == ExportKind::Har {
            self.export_har();
            return;
        }
        let streams = kind == ExportKind::StreamsCsv;
        if (streams && self.visible_streams.is_empty()) || (!streams && self.filtered.is_empty()) {
            self.status = Status::new(StatusKind::Warn, "Nothing to export: nothing is shown");
            return;
        }
        let (title, label, ext, name) = match kind {
            ExportKind::Pcap => ("Export the shown packets", "Packet capture", "pcap", "capture.pcap"),
            ExportKind::PacketsCsv => ("Export the shown packets as CSV", "CSV", "csv", "packets.csv"),
            ExportKind::PacketsJson => ("Export the shown packets as JSON", "JSON", "json", "packets.json"),
            ExportKind::StreamsCsv => ("Export the shown streams as CSV", "CSV", "csv", "streams.csv"),
            ExportKind::Har => unreachable!("exported above"),
        };
        let Some(path) = rfd::FileDialog::new().set_title(title).add_filter(label, &[ext]).set_file_name(name).save_file() else {
            return;
        };
        let first_ts = self.first_ts.unwrap_or(0.0);
        let names = |ip: Option<IpAddr>| self.names_for(ip);
        let (packets, filtered) = (&self.packets, &self.filtered);
        let shown = || filtered.iter().map(move |&i| &packets[i]);
        let res: std::io::Result<usize> = match kind {
            ExportKind::Pcap => {
                let linktype = packets[filtered[0]].linktype;
                std::fs::File::create(&path).and_then(|f| export::write_pcap(std::io::BufWriter::new(f), linktype, shown()))
            }
            ExportKind::PacketsCsv => std::fs::write(&path, export::packets_csv(shown(), first_ts, &names)).map(|_| filtered.len()),
            ExportKind::PacketsJson => std::fs::write(&path, export::packets_json(shown(), first_ts, &names)).map(|_| filtered.len()),
            ExportKind::StreamsCsv => std::fs::write(
                &path,
                export::streams_csv(self.visible_streams.iter().map(|&s| (s, &self.streams.streams[s])), first_ts, &names),
            )
            .map(|_| self.visible_streams.len()),
            ExportKind::Har => unreachable!("exported above"),
        };
        match res {
            Ok(n) => {
                self.status = Status::new(
                    StatusKind::Done,
                    format!("Exported {n} {} to {}", if streams { "streams" } else { "packets" }, path.display()),
                )
            }
            Err(e) => self.error = Some(format!("Export failed: {e}")),
        }
    }

    /// The HTTP requests and responses of conversations (decrypted when keys are loaded).
    fn http_entries(&mut self, sids: &[usize]) -> Vec<export::HarEntry> {
        let mut entries = Vec::new();
        for &sid in sids {
            self.ensure_decrypted(sid);
            let raw = &self.streams.streams[sid];
            let https = matches!(raw.app, Some("tls" | "quic")) || raw.server.1 == 443;
            entries.extend(export::http_entries(view_stream(&self.streams, &self.decrypted, sid), sid, https));
        }
        entries
    }

    /// Every HTTP request and response in the shown streams as one HAR file.
    fn export_har(&mut self) {
        let sids = self.visible_streams.clone();
        let entries = self.http_entries(&sids);
        if entries.is_empty() {
            self.status = Status::new(
                StatusKind::Warn,
                if self.keylog.is_none() {
                    "No HTTP in the shown streams. For HTTPS, load a key log first (HTTPS keys ▾)."
                } else {
                    "No HTTP in the shown streams"
                },
            );
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export HTTP as HAR")
            .add_filter("HTTP Archive", &["har"])
            .set_file_name("capture.har")
            .save_file()
        else {
            return;
        };
        let n = entries.len();
        match std::fs::write(&path, export::har(entries, inflate)) {
            Ok(()) => {
                self.status = Status::new(
                    StatusKind::Done,
                    format!("Exported {n} HTTP request{} to {}", if n == 1 { "" } else { "s" }, path.display()),
                )
            }
            Err(e) => self.error = Some(format!("Export failed: {e}")),
        }
    }

    /// Open a capture file (from the dialog, the recent list or a drop).
    fn open_path(&mut self, path: String) {
        self.source = SourceKind::File;
        self.file_path = path;
        self.start_capture();
    }

    /// Open a capture file dropped on the window; show a hint while dragging.
    fn file_drops(&mut self, ctx: &egui::Context) {
        let dropped: Option<String> = crate::dropfiles::take()
            .first()
            .map(|p| p.display().to_string())
            .or_else(|| ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().display().to_string())));
        if let Some(path) = dropped {
            self.open_path(path);
        }
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.content_rect();
            let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop_hint")));
            p.rect_filled(screen, CornerRadius::ZERO, rgba(6, 7, 19, 200));
            p.rect_stroke(
                screen.shrink(18.0),
                CornerRadius::same(18),
                egui::Stroke::new(2.0_f32, theme::ACCENT2),
                egui::StrokeKind::Inside,
            );
            p.text(screen.center(), Align2::CENTER_CENTER, "Drop to open the capture file", FontId::proportional(24.0), theme::TEXT);
        }
    }

    /// Colour of the first colouring rule that matches, if any.
    fn row_color(&self, p: &ParsedPacket) -> Option<Color32> {
        self.color_rules.iter().find(|r| r.compiled.as_ref().is_some_and(|f| f.matches(p, &self.names))).map(|r| r.color)
    }

    fn color_rules_window(&mut self, ctx: &egui::Context) {
        if !self.show_color_rules {
            return;
        }
        let mut open = true;
        let mut remove = None;
        let mut swap = None;
        let mut add = false;
        let mut reset = false;
        let n = self.color_rules.len();
        egui::Window::new("Colouring rules")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(560.0)
            .pivot(egui::Align2::CENTER_CENTER)
            .default_pos(ctx.content_rect().center())
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Packets matching a rule's display filter get its colour in the packet list. The first matching rule wins.",
                    )
                    .small()
                    .color(theme::WEAK),
                );
                ui.add_space(6.0);
                for (i, r) in self.color_rules.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        egui::color_picker::color_edit_button_srgba(ui, &mut r.color, egui::color_picker::Alpha::Opaque);
                        let edit = ui.add(
                            egui::TextEdit::singleline(&mut r.filter)
                                .hint_text("display filter, e.g. host == 10.0.0.5")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(320.0),
                        );
                        if edit.changed() {
                            r.recompile();
                        }
                        if ui.add_enabled(i > 0, egui::Button::new("↑")).on_hover_text("Move up").clicked() {
                            swap = Some((i, i - 1));
                        }
                        if ui.add_enabled(i + 1 < n, egui::Button::new("↓")).on_hover_text("Move down").clicked() {
                            swap = Some((i, i + 1));
                        }
                        if ui.add(IconButton::new(Icon::Close, "")).on_hover_text("Remove this rule").clicked() {
                            remove = Some(i);
                        }
                    });
                    if let Some(e) = &r.error {
                        ui.label(RichText::new(e.as_str()).small().color(theme::BAD));
                    }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Add a rule").clicked() {
                        add = true;
                    }
                    if ui.button("Reset to defaults").clicked() {
                        reset = true;
                    }
                });
            });
        if let Some((a, b)) = swap {
            self.color_rules.swap(a, b);
        }
        if let Some(i) = remove {
            self.color_rules.remove(i);
        }
        if add {
            self.color_rules.push(ColorRule::new(Color32::from_rgb(170, 140, 255), ""));
        }
        if reset {
            self.color_rules = default_color_rules();
        }
        if !open {
            self.show_color_rules = false;
        }
    }

    fn save_stream_as(&mut self, sid: usize, kind: SaveKind) {
        let first_ts = self.first_ts.unwrap_or(0.0);
        let har = if matches!(kind, SaveKind::Har) {
            let entries = self.http_entries(&[sid]);
            if entries.is_empty() {
                self.status = Status::new(StatusKind::Warn, "No HTTP requests in this conversation");
                return;
            }
            export::har(entries, inflate)
        } else {
            String::new()
        };
        self.ensure_decrypted(sid);
        if matches!(kind, SaveKind::Messages | SaveKind::MessagesJson) {
            self.ensure_msg_cache(sid);
        }
        let s = view_stream(&self.streams, &self.decrypted, sid);
        let side = |client: bool| -> Vec<u8> {
            s.chunks.iter().filter(|c| c.from_client == client).flat_map(|c| c.data.iter().copied()).collect()
        };
        let (name, label, ext, data): (String, &str, &str, Vec<u8>) = match kind {
            SaveKind::Text => (format!("stream-{sid}.txt"), "Text", "txt", conversation_text(s, false, first_ts).into_bytes()),
            SaveKind::Client => (format!("stream-{sid}-client.bin"), "Binary", "bin", side(true)),
            SaveKind::Server => (format!("stream-{sid}-server.bin"), "Binary", "bin", side(false)),
            SaveKind::Messages => {
                let text = self.msg_cache.as_ref().filter(|c| c.sid == sid).map(messages_text).unwrap_or_default();
                (format!("stream-{sid}-messages.txt"), "Text", "txt", text.into_bytes())
            }
            SaveKind::MessagesJson => {
                let text = self
                    .msg_cache
                    .as_ref()
                    .filter(|c| c.sid == sid)
                    .map(|c| export::messages_json(&c.list, first_ts, inflate))
                    .unwrap_or_default();
                (format!("stream-{sid}-messages.json"), "JSON", "json", text.into_bytes())
            }
            SaveKind::Har => (format!("stream-{sid}.har"), "HTTP Archive", "har", har.into_bytes()),
        };
        let Some(path) = rfd::FileDialog::new().set_title("Save").set_file_name(name).add_filter(label, &[ext]).save_file() else {
            return;
        };
        match std::fs::write(&path, data) {
            Ok(()) => self.status = Status::new(StatusKind::Done, format!("Saved {}", path.display())),
            Err(e) => self.error = Some(format!("Save failed: {e}")),
        }
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};
        let (prev, next, filter_key) = ctx.input_mut(|i| {
            (i.consume_key(Modifiers::SHIFT, Key::F3), i.consume_key(Modifiers::NONE, Key::F3), i.consume_key(Modifiers::COMMAND, Key::L))
        });
        if prev || next {
            self.find.open = true;
            self.find_go(if prev { -1 } else { 1 });
        }
        if filter_key {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique(DISPLAY_FILTER_ID)));
            self.open_popup(FilterKind::Display);
        }
        let (help, find, toggle, open, export, t1, t2, t3) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::NONE, Key::F1),
                i.consume_key(Modifiers::COMMAND, Key::F),
                i.consume_key(Modifiers::COMMAND, Key::E),
                i.consume_key(Modifiers::COMMAND, Key::O),
                i.consume_key(Modifiers::COMMAND, Key::S),
                i.consume_key(Modifiers::COMMAND, Key::Num1),
                i.consume_key(Modifiers::COMMAND, Key::Num2),
                i.consume_key(Modifiers::COMMAND, Key::Num3),
            )
        });
        if help {
            self.show_help = !self.show_help;
        }
        if find {
            self.find.open = true;
            self.find.focus = true;
            if self.tab == Tab::Overview {
                self.tab = Tab::Packets;
            }
        }
        if toggle {
            if self.capture.is_some() {
                self.stop_capture();
            } else {
                self.source = SourceKind::Device;
                self.start_capture();
            }
        }
        if open {
            self.open_file_dialog();
        }
        if export {
            self.export_visible();
        }
        if t1 {
            self.tab = Tab::Packets;
        }
        if t2 {
            self.tab = Tab::Streams;
        }
        if t3 {
            self.tab = Tab::Overview;
        }
    }

    /// Shown in the title bar next to the app name.
    fn subtitle(&self) -> String {
        match (&self.capture, self.source) {
            (Some(_), SourceKind::Device) => self.devices.get(self.selected_device).map(|d| d.label()).unwrap_or_default(),
            (_, SourceKind::File) if !self.packets.is_empty() => {
                std::path::Path::new(&self.file_path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()
            }
            _ => String::new(),
        }
    }

    // ───────────────────────────── UI: packets ─────────────────────────────

    fn packets_view(&mut self, root: &mut egui::Ui) {
        if self.packets.is_empty() && self.capture.is_none() {
            self.welcome(root);
            return;
        }
        egui::Panel::bottom("packet_detail").resizable(true).default_size(360.0).min_size(120.0).show(root, |ui| self.packet_detail(ui));
        egui::CentralPanel::default().show(root, |ui| self.packet_table(ui));
    }

    fn packet_table(&mut self, ui: &mut egui::Ui) {
        let mut clicked = None;
        let mut double = None;
        let mut new_filter: Option<String> = None;
        let mut copy: Option<String> = None;
        // Wheel or scrollbar input over the list: the user is scrolling it.
        let area = ui.max_rect();
        if ui.input(|i| i.pointer.hover_pos().is_some_and(|p| area.contains(p)) && (i.is_scrolling() || i.pointer.primary_down())) {
            self.packet_scroll.user_until = ui.input(|i| i.time) + 0.6;
        }
        let mut jumped = false;
        // On a narrow window the table scrolls sideways instead of cutting off its last columns.
        let shown =
            Col::ALL.into_iter().filter(|c| *c == Col::Info || self.columns.contains(c)).filter(|c| *c != Col::Process || self.any_process);
        let (n, needed) = shown.fold((0.0, 0.0), |(n, w), c| (n + 1.0, w + c.start_width(self.time_fmt)));
        let table_w = ui.available_width().max(needed + n * ui.spacing().item_spacing.x);
        let out = egui::ScrollArea::horizontal()
            .id_salt("packet_hscroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(table_w);
                ui.push_id("packet_table", |ui| {
                    ui.style_mut().interaction.selectable_labels = false;
                    // Shown columns in their fixed order; the program column only once programs are known.
                    let cols: Vec<Col> = Col::ALL
                        .into_iter()
                        .filter(|c| *c == Col::Info || self.columns.contains(c))
                        .filter(|c| *c != Col::Process || self.any_process)
                        .collect();
                    // Column that paints a coloured row's background (clipped columns can't paint past their cell).
                    let band_col = cols.iter().position(|c| !matches!(c, Col::Source | Col::Destination | Col::Process | Col::Info));
                    let mut table = TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .sense(egui::Sense::click())
                        .stick_to_bottom(self.autoscroll)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for c in &cols {
                        table = table.column(c.column(self.time_fmt));
                    }
                    if let Some(row) = self.scroll_packet_row.take() {
                        table = table.scroll_to_row(row, Some(egui::Align::Center));
                        jumped = true;
                    } else if self.autoscroll && self.packet_scroll.offset < self.packet_scroll.max - 1.0 {
                        // Following but not at the end (just switched back on, or packets
                        // arrived faster than the list caught up): go to the end.
                        table = table.vertical_scroll_offset(self.packet_scroll.max);
                    }
                    table
                        .min_scrolled_height(0.0)
                        .header(22.0, |mut h| {
                            for c in &cols {
                                let title = if *c == Col::Time { self.time_fmt.header() } else { c.title() };
                                h.col(|ui| {
                                    ui.label(RichText::new(title).strong().color(theme::ACCENT));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(20.0, self.filtered.len(), |mut row| {
                                let idx = self.filtered[row.index()];
                                let p = &self.packets[idx];
                                let selected = self.selected_packet == Some(idx);
                                row.set_selected(selected);
                                let prev_ts = row.index().checked_sub(1).map(|r| self.packets[self.filtered[r]].ts);
                                // The selection colour wins over colouring rules.
                                let tint = if selected { None } else { self.row_color(p) };
                                for (ci, c) in cols.iter().enumerate() {
                                    row.col(|ui| {
                                        if let Some(t) = tint {
                                            let half = 0.5 * ui.spacing().item_spacing;
                                            let cell = ui.max_rect().expand2(half);
                                            // One band across the whole row, painted from the first column that
                                            // isn't clipped (so it can reach the other cells), else per cell.
                                            let rect = match band_col {
                                                Some(b) if b == ci => Some(Rect::from_x_y_ranges(ui.clip_rect().x_range(), cell.y_range())),
                                                Some(_) => None,
                                                None => Some(cell),
                                            };
                                            if let Some(rect) = rect {
                                                ui.painter().rect_filled(rect, CornerRadius::ZERO, with_alpha(t, 46));
                                            }
                                        }
                                        match c {
                                            Col::No => {
                                                ui.label(RichText::new((idx + 1).to_string()).color(theme::WEAK));
                                            }
                                            Col::Time => {
                                                ui.label(match self.time_fmt {
                                                    TimeFmt::Relative => format!("{:.6}", self.rel_time(p.ts)),
                                                    TimeFmt::Delta => format!("{:.6}", prev_ts.map_or(0.0, |t| p.ts - t)),
                                                    TimeFmt::Clock => clock::time_of_day(p.ts),
                                                    TimeFmt::Date => clock::date_time(p.ts),
                                                    TimeFmt::Epoch => format!("{:.6}", p.ts),
                                                });
                                            }
                                            Col::Source | Col::Destination => {
                                                let (text, ip) = if *c == Col::Source {
                                                    (p.src_endpoint(), p.src_ip)
                                                } else {
                                                    (p.dst_endpoint(), p.dst_ip)
                                                };
                                                let r = ui.add(egui::Label::new(text).truncate());
                                                let n = self.names_for(ip);
                                                if !n.is_empty() {
                                                    r.on_hover_text(n);
                                                }
                                            }
                                            Col::Protocol => {
                                                let tp = p.top_proto();
                                                ui.label(RichText::new(tp.to_ascii_uppercase()).color(theme::proto_color(tp)).strong());
                                            }
                                            Col::Length => {
                                                ui.label(p.wire_len.to_string());
                                            }
                                            Col::Process => {
                                                if let Some(n) = &p.process {
                                                    ui.add(egui::Label::new(RichText::new(n.to_string()).color(theme::ACCENT2)).truncate());
                                                }
                                            }
                                            Col::Info => {
                                                let col = if p.tcp_note.is_some_and(crate::filter::is_problem) {
                                                    theme::WARN
                                                } else {
                                                    theme::TEXT
                                                };
                                                ui.add(egui::Label::new(RichText::new(&p.info).color(col)).truncate());
                                            }
                                        }
                                    });
                                }
                                let resp = row.response();
                                if resp.clicked() {
                                    clicked = Some(idx);
                                }
                                if resp.double_clicked() {
                                    double = Some(idx);
                                }
                                resp.context_menu(|ui| {
                                    ui.label(RichText::new(format!("Packet #{}", idx + 1)).color(theme::WEAK));
                                    if let Some(ip) = p.src_ip {
                                        if ui.button(format!("Filter: host {ip}  (source)")).clicked() {
                                            new_filter = Some(format!("host == {ip}"));
                                            ui.close();
                                        }
                                    }
                                    if let Some(ip) = p.dst_ip {
                                        if ui.button(format!("Filter: host {ip}  (destination)")).clicked() {
                                            new_filter = Some(format!("host == {ip}"));
                                            ui.close();
                                        }
                                    }
                                    if let Some(sid) = p.stream_id {
                                        if ui.button(format!("Filter: this conversation (stream == {sid})")).clicked() {
                                            new_filter = Some(format!("stream == {sid}"));
                                            ui.close();
                                        }
                                    }
                                    if let Some(port) = p.dst_port {
                                        if ui.button(format!("Filter: port {port}")).clicked() {
                                            new_filter = Some(format!("port == {port}"));
                                            ui.close();
                                        }
                                    }
                                    if ui.button(format!("Filter: {}", p.top_proto())).clicked() {
                                        new_filter = Some(p.top_proto().to_string());
                                        ui.close();
                                    }
                                    if let Some(n) = &p.process {
                                        if ui.button(format!("Filter: program {n}")).clicked() {
                                            new_filter = Some(format!("process == \"{n}\""));
                                            ui.close();
                                        }
                                    }
                                    if let Some(ip) = p.src_ip {
                                        if ui.button(format!("Hide host {ip}")).clicked() {
                                            new_filter = Some(format!("host != {ip}"));
                                            ui.close();
                                        }
                                    }
                                    ui.separator();
                                    if ui.button("Copy summary").clicked() {
                                        copy = Some(format!("{} → {}  {}  {}", p.src_endpoint(), p.dst_endpoint(), p.top_proto(), p.info));
                                        ui.close();
                                    }
                                    let payload = p.payload();
                                    if !payload.is_empty() {
                                        if ui.button(format!("Copy payload as hex ({} bytes)", payload.len())).clicked() {
                                            copy = Some(payload.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "));
                                            ui.close();
                                        }
                                        if ui.button("Copy payload as text").clicked() {
                                            copy = Some(String::from_utf8_lossy(payload).into_owned());
                                            ui.close();
                                        }
                                    }
                                    ui.menu_button("Copy address", |ui| {
                                        for ep in [p.src_endpoint(), p.dst_endpoint()] {
                                            if ui.button(&ep).clicked() {
                                                copy = Some(ep.clone());
                                                ui.close();
                                            }
                                        }
                                    });
                                });
                            });
                        })
                })
            })
            .inner;
        self.track_packet_scroll(ui, out.inner, jumped);
        // Buttons over the list's bottom-right corner: to the newest packet, and to the first
        // (above the other when both show). Both stay hidden while a jump is under way, so
        // neither flashes up or moves under the mouse.
        let ps = self.packet_scroll;
        let now = ui.input(|i| i.time);
        let settled = now >= self.packet_jump_until;
        let show_end = settled && !self.autoscroll && ps.offset < ps.max - 1.0;
        let show_top = settled && ps.offset > 40.0 && !self.filtered.is_empty();
        if !settled {
            ui.ctx().request_repaint_after(Duration::from_secs_f64(self.packet_jump_until - now));
        }
        let corner = pos2(area.right() - 24.0, area.bottom() - 14.0);
        let floating = |id: &str, y: f32, button: IconButton, tip: &str| {
            egui::Area::new(egui::Id::unique(id))
                .fixed_pos(corner - vec2(0.0, y))
                .pivot(Align2::RIGHT_BOTTOM)
                .show(ui.ctx(), |ui| ui.add(button).on_hover_text(tip).clicked())
                .inner
        };
        if show_end {
            let (text, tip) = if self.capture.is_some() {
                ("Follow new packets", "Go to the newest packet and keep following new ones")
            } else {
                ("Jump to end", "Go to the last packet")
            };
            if floating("packet_jump_end", 0.0, IconButton::new(Icon::Down, text).fill(rgba(100, 76, 200, 235)), tip) {
                self.autoscroll = true;
                self.packet_jump_until = now + 0.4;
            }
        }
        if show_top
            && floating(
                "packet_jump_top",
                if show_end { 34.0 } else { 0.0 },
                IconButton::new(Icon::Up, "Top").fill(rgba(34, 34, 78, 235)),
                "Go to the first packet",
            )
        {
            self.autoscroll = false;
            self.scroll_packet_row = Some(0);
            self.packet_jump_until = now + 0.4;
        }
        if let Some(i) = clicked {
            self.selected_packet = Some(i);
            self.autoscroll = false;
        }
        if let Some(i) = double {
            if let Some(sid) = self.packets[i].stream_id {
                self.open_stream(sid);
            }
        }
        if let Some(f) = new_filter {
            self.set_filter(f);
        }
        if let Some(c) = copy {
            ui.ctx().copy_text(c);
        }
    }

    /// Turns following new packets off when the user scrolls up, and back on
    /// when they scroll down to the end of the list.
    fn track_packet_scroll(&mut self, ui: &egui::Ui, out: egui::scroll_area::ScrollAreaOutput<()>, jumped: bool) {
        let offset = out.state.clamped_offset().y;
        let content = out.content_size.y;
        let max = (content - out.inner_rect.height()).max(0.0);
        let prev = self.packet_scroll;
        let by_user = ui.input(|i| i.time) < prev.user_until;
        let at_end = offset >= max - 1.0;
        if self.autoscroll && by_user && offset < prev.offset - 0.5 && content >= prev.content && !at_end {
            self.autoscroll = false;
        } else if !self.autoscroll && by_user && !jumped && offset > prev.offset + 0.5 && at_end {
            self.autoscroll = true;
        }
        self.packet_scroll = ListScroll { offset, content, max, ..prev };
    }

    fn open_stream(&mut self, sid: usize) {
        self.select_stream(sid);
        self.tab = Tab::Streams;
    }

    fn select_stream(&mut self, sid: usize) {
        if self.selected_stream == Some(sid) {
            return;
        }
        self.selected_stream = Some(sid);
        self.selected_msg = None;
        self.msg_search.clear();
        // Known protocols read best decoded; everything else as messages.
        if matches!(self.stream_tab, StreamTab::Decoded | StreamTab::Messages) {
            let app = self.streams.streams.get(sid).and_then(|s| s.app);
            self.stream_tab = if matches!(app, Some("http" | "dns" | "mdns" | "tls")) { StreamTab::Decoded } else { StreamTab::Messages };
        }
    }

    fn ensure_packet_cache(&mut self, idx: usize) {
        if self.packet_cache.as_ref().is_some_and(|c| c.idx == idx) {
            return;
        }
        let p = &self.packets[idx];
        let layers = crate::packet::layers(p);
        let mut spans: Vec<Span> = Vec::new();
        for (i, l) in layers.iter().filter(|l| l.range.is_some()).enumerate() {
            if let Some(r) = &l.range {
                spans.push(Span { range: r.clone(), color: theme::LAYER_COLORS[i % theme::LAYER_COLORS.len()], label: l.name.clone() });
            }
        }
        let pr = p.payload.clone();
        if !pr.is_empty() && !spans.iter().any(|s| s.range == pr) {
            spans.push(Span { range: pr, color: theme::TEXT, label: "Payload".into() });
        }
        self.packet_cache =
            Some(PacketCache { idx, layers, text: decode::text_view(p.payload()), decoded: decode::decode_packet(p, inflate), spans });
    }

    fn packet_detail(&mut self, ui: &mut egui::Ui) {
        let Some(idx) = self.selected_packet else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Select a packet to preview its decoded data.").color(theme::WEAK));
            });
            return;
        };
        self.ensure_packet_cache(idx);
        let mut go_stream = None;
        let mut copy: Option<String> = None;
        let p = &self.packets[idx];
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Packet #{}", idx + 1)).strong().size(15.0));
            ui.label(RichText::new(format!("{} → {}", p.src_endpoint(), p.dst_endpoint())).color(theme::WEAK));
            chip(ui, p.top_proto().to_ascii_uppercase(), theme::proto_color(p.top_proto()));
            ui.separator();
            ui.selectable_value(&mut self.packet_tab, PacketTab::Decoded, "Decoded");
            ui.selectable_value(&mut self.packet_tab, PacketTab::Layers, "Layers");
            ui.selectable_value(&mut self.packet_tab, PacketTab::Hex, "Hex");
            ui.selectable_value(&mut self.packet_tab, PacketTab::Text, "Payload text");
            ui.separator();
            if let Some(sid) = p.stream_id {
                if ui.add(IconButton::new(Icon::Swap, format!("Follow stream #{sid}"))).clicked() {
                    go_stream = Some(sid);
                }
            }
            if ui.button("Copy").on_hover_text("Copy the current view").clicked() {
                let c = self.packet_cache.as_ref().expect("cache built above");
                copy = Some(match self.packet_tab {
                    PacketTab::Hex => decode::hexdump(&p.data, usize::MAX),
                    PacketTab::Text => c.text.clone(),
                    PacketTab::Decoded => sections_text(&c.decoded),
                    PacketTab::Layers => layers_text(&c.layers),
                });
            }
        });
        ui.separator();
        let scroll = match self.find.packet_scroll {
            Some((i, off, frames)) if i == idx => {
                self.find.packet_scroll = (frames > 1).then_some((i, off, frames - 1));
                if frames > 1 {
                    ui.ctx().request_repaint();
                }
                Some(off)
            }
            _ => {
                self.find.packet_scroll = None;
                None
            }
        };
        let cache = self.packet_cache.as_ref().expect("cache built above");
        match self.packet_tab {
            PacketTab::Hex => {
                // Every Find match in this packet, while Find is open.
                let matches = self
                    .find
                    .pattern
                    .as_ref()
                    .filter(|_| self.find.open)
                    .map(|pat| search::all(&p.data, pat, MAX_PACKET_HITS))
                    .unwrap_or_default();
                let id = egui::Id::unique(("pkt_hex", idx));
                if matches.is_empty() {
                    hexview::hex_view(ui, id, &p.data, &cache.spans, scroll);
                } else {
                    let mut spans = cache.spans.clone();
                    spans.extend(matches.into_iter().map(|range| Span { range, color: theme::WARN, label: "search match".into() }));
                    hexview::hex_view(ui, id, &p.data, &spans, scroll);
                }
            }
            tab => {
                egui::ScrollArea::both().id_salt("packet_detail_scroll").auto_shrink([false, false]).show(ui, |ui| match tab {
                    PacketTab::Layers => {
                        for (i, l) in cache.layers.iter().enumerate() {
                            let color = cache.spans.iter().find(|s| s.label == l.name).map_or(theme::TEXT, |s| s.color);
                            egui::CollapsingHeader::new(RichText::new(&l.name).strong().color(color))
                                .id_salt(("layer", i))
                                .default_open(true)
                                .show(ui, |ui| {
                                    egui::Grid::new(("layer_grid", i)).num_columns(2).striped(true).show(ui, |ui| {
                                        for (k, v) in &l.fields {
                                            ui.label(RichText::new(k).color(theme::WEAK));
                                            ui.label(v);
                                            ui.end_row();
                                        }
                                    });
                                });
                        }
                    }
                    PacketTab::Decoded => {
                        if cache.decoded.is_empty() {
                            if p.payload().is_empty() {
                                ui.label(RichText::new("This packet has no payload.").color(theme::WEAK));
                            } else {
                                ui.label(
                                    RichText::new(format!(
                                        "No decoder matched these {} bytes. The stream's Messages tab usually reads better.",
                                        p.payload().len()
                                    ))
                                    .color(theme::WEAK),
                                );
                                mono(ui, &cache.text);
                            }
                        } else {
                            show_sections(ui, &cache.decoded, "pkt", &mut self.json_as_text, None);
                        }
                    }
                    _ => {
                        if cache.text.is_empty() {
                            ui.label(RichText::new("No payload.").color(theme::WEAK));
                        } else {
                            mono(ui, &cache.text);
                        }
                    }
                });
            }
        }
        if let Some(t) = copy {
            ui.ctx().copy_text(t);
            self.status = Status::new(StatusKind::Done, "Copied to clipboard");
        }
        if let Some(sid) = go_stream {
            self.open_stream(sid);
        }
    }

    // ───────────────────────────── UI: streams ─────────────────────────────

    fn streams_view(&mut self, root: &mut egui::Ui) {
        let full = root.ctx().content_rect().height();
        // The conversation list above always keeps a few rows.
        egui::Panel::bottom("stream_detail")
            .resizable(true)
            .default_size(full * 0.58)
            .size_range(160.0..=(full - 260.0).max(160.0))
            .show(root, |ui| self.stream_detail(ui));
        egui::CentralPanel::default().show(root, |ui| self.stream_table(ui));
    }

    fn stream_table(&mut self, ui: &mut egui::Ui) {
        let mut clicked = None;
        let mut new_filter: Option<String> = None;
        // On a narrow window the table scrolls sideways instead of cutting off its last columns.
        let table_w = ui.available_width().max(1325.0 + 11.0 * ui.spacing().item_spacing.x);
        egui::ScrollArea::horizontal().id_salt("stream_hscroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_width(table_w);
            ui.push_id("stream_table", |ui| {
                ui.style_mut().interaction.selectable_labels = false;
                let mut table = TableBuilder::new(ui);
                if let Some(row) = self.scroll_stream_row.take() {
                    table = table.scroll_to_row(row, Some(egui::Align::Center));
                }
                table
                    .striped(true)
                    .resizable(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::initial(50.0).at_least(30.0))
                    .column(Column::initial(50.0).at_least(40.0))
                    .column(Column::initial(55.0).at_least(40.0))
                    .column(Column::initial(200.0).at_least(80.0).clip(true))
                    .column(Column::initial(200.0).at_least(80.0).clip(true))
                    .column(Column::initial(200.0).at_least(60.0).clip(true))
                    .column(Column::initial(110.0).at_least(40.0).clip(true))
                    .column(Column::initial(65.0).at_least(40.0))
                    .column(Column::initial(160.0).at_least(60.0))
                    .column(Column::initial(75.0).at_least(40.0))
                    .column(Column::remainder().at_least(160.0))
                    .min_scrolled_height(0.0)
                    .header(22.0, |mut h| {
                        for t in [
                            "#",
                            "Proto",
                            "App",
                            "Client",
                            "Server",
                            "Server name",
                            "Program",
                            "Packets",
                            "Bytes  C→S / S→C",
                            "Duration",
                            "State",
                        ] {
                            h.col(|ui| {
                                ui.label(RichText::new(t).strong().color(theme::ACCENT));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(20.0, self.visible_streams.len(), |mut row| {
                            let sid = self.visible_streams[row.index()];
                            let s = &self.streams.streams[sid];
                            row.set_selected(self.selected_stream == Some(sid));
                            row.col(|ui| {
                                ui.label(RichText::new(sid.to_string()).color(theme::WEAK));
                            });
                            row.col(|ui| {
                                ui.label(s.proto_name());
                            });
                            row.col(|ui| {
                                let app = s.app.unwrap_or("");
                                ui.label(RichText::new(app.to_ascii_uppercase()).color(theme::proto_color(app)).strong());
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(RichText::new(s.client_label()).color(theme::CLIENT)).truncate());
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(RichText::new(s.server_label()).color(theme::SERVER)).truncate());
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(self.names_for(Some(s.server.0))).truncate());
                            });
                            row.col(|ui| {
                                if let Some(n) = &s.process {
                                    ui.add(egui::Label::new(RichText::new(n.to_string()).color(theme::ACCENT2)).truncate());
                                }
                            });
                            row.col(|ui| {
                                ui.label(s.packets.len().to_string());
                            });
                            row.col(|ui| {
                                ui.label(format!("{} / {}", human_bytes(s.bytes_client), human_bytes(s.bytes_server)));
                            });
                            row.col(|ui| {
                                ui.label(format!("{:.2}s", s.duration()));
                            });
                            row.col(|ui| {
                                let st = s.state();
                                ui.label(RichText::new(st).color(if st == "open" { theme::GOOD } else { theme::WEAK }));
                                let problems = s.health.problems();
                                if problems > 0 {
                                    ui.label(
                                        RichText::new(format!("· {problems} issue{}", if problems == 1 { "" } else { "s" }))
                                            .color(theme::WARN),
                                    )
                                    .on_hover_text("Retransmissions, resets, zero windows or missing data; see the stream details");
                                }
                            });
                            let resp = row.response();
                            if resp.clicked() {
                                clicked = Some(sid);
                            }
                            resp.context_menu(|ui| {
                                if ui.button(format!("Filter: this stream (stream == {sid})")).clicked() {
                                    new_filter = Some(format!("stream == {sid}"));
                                    ui.close();
                                }
                                if ui.button(format!("Filter: host {}", s.server.0)).clicked() {
                                    new_filter = Some(format!("host == {}", s.server.0));
                                    ui.close();
                                }
                                if ui.button(format!("Filter: port {}", s.server.1)).clicked() {
                                    new_filter = Some(format!("port == {}", s.server.1));
                                    ui.close();
                                }
                            });
                        });
                    });
            })
        });
        if let Some(s) = clicked {
            self.select_stream(s);
        }
        if let Some(f) = new_filter {
            self.set_filter(f);
        }
    }

    // ───────────────────────────── HTTPS decryption ─────────────────────────────

    fn invalidate_stream_views(&mut self) {
        self.stream_cache = None;
        self.conv_cache = None;
        self.msg_cache = None;
        self.msg_detail = None;
        self.hex_rows = None;
    }

    /// Start using a key log file (it may not exist yet; it's re-read when it changes).
    fn load_keylog(&mut self, path: String) {
        self.keylog = Some(KeyLogState { path, keys: tlsdec::KeyLog::default(), modified: None, checked: Instant::now() });
        self.decrypted.clear();
        self.invalidate_stream_views();
        self.reload_keylog();
    }

    fn reload_keylog(&mut self) {
        let Some(k) = self.keylog.as_mut() else { return };
        k.checked = Instant::now();
        let modified = std::fs::metadata(&k.path).and_then(|m| m.modified()).ok();
        if modified.is_some() && modified == k.modified {
            return;
        }
        k.modified = modified;
        k.keys = std::fs::read_to_string(&k.path).map(|t| tlsdec::KeyLog::parse(&t)).unwrap_or_default();
        // Browsers add keys as they open connections: conversations decrypted
        // without problems keep going; the others try again with the new keys.
        let before = self.decrypted.len();
        self.decrypted.retain(|_, d| d.complete());
        if self.decrypted.len() != before {
            self.invalidate_stream_views();
        }
    }

    /// Empty the key log file (it grows with every connection the browser makes).
    fn empty_keylog(&mut self) {
        let Some(k) = self.keylog.as_mut() else { return };
        match std::fs::File::create(&k.path) {
            Ok(_) => {
                let n = k.keys.len();
                k.modified = None;
                self.reload_keylog();
                self.status = Status::new(StatusKind::Done, format!("Cleared {n} logged keys"));
            }
            Err(e) => self.error = Some(format!("Couldn't clear the key file: {e}")),
        }
    }

    /// Re-read the key log every couple of seconds if it changed (browsers append to it).
    fn poll_keylog(&mut self) {
        if self.keylog.as_ref().is_some_and(|k| k.checked.elapsed() > Duration::from_secs(2)) {
            self.reload_keylog();
        }
    }

    /// The key log file browsers are pointed at by "Make browsers log their keys".
    fn browser_keylog_path() -> Option<std::path::PathBuf> {
        crate::saved::config_base().map(|b| b.join("Packetarium").join("sslkeys.log"))
    }

    /// Run an environment change in the background and show its message when done.
    fn run_env_job(&mut self, ctx: &egui::Context, job: impl FnOnce() -> Result<String, String> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        });
        self.env_job = Some(rx);
    }

    fn poll_env_job(&mut self) {
        poll_job(&mut self.env_job, &mut self.status, &mut self.error);
        poll_job(&mut self.save_job, &mut self.status, &mut self.error);
    }

    /// Point SSLKEYLOGFILE (for this user) at a file in our settings folder and load it.
    fn setup_browser_keylog(&mut self, ctx: &egui::Context) {
        let Some(path) = Self::browser_keylog_path() else {
            self.error = Some("No settings folder found".into());
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if !path.exists() {
            let _ = std::fs::write(&path, b"");
        }
        let p = path.display().to_string();
        self.load_keylog(p.clone());
        self.status = Status::new(StatusKind::Busy, "Setting up browser key logging…");
        self.run_env_job(ctx, move || {
            assoc::set_user_env("SSLKEYLOGFILE", &p)?;
            Ok(format!("Browsers started from now on log their HTTPS keys to {p}. Close all browser windows and open it again."))
        });
    }

    /// Stop decrypting; if browsers were pointed at our key log, undo that too.
    fn stop_decrypting(&mut self, ctx: &egui::Context) {
        let ours = Self::browser_keylog_path().map(|p| p.display().to_string());
        let was_ours = cfg!(windows) && self.keylog.as_ref().is_some_and(|k| Some(&k.path) == ours.as_ref());
        self.keylog = None;
        self.decrypted.clear();
        self.invalidate_stream_views();
        if was_ours {
            self.status = Status::new(StatusKind::Busy, "Turning off browser key logging…");
            self.run_env_job(ctx, || {
                assoc::remove_user_env("SSLKEYLOGFILE")?;
                Ok("Stopped decrypting. Browsers stop logging their keys once they are restarted.".into())
            });
        } else {
            self.status = Status::new(StatusKind::Done, "Stopped decrypting HTTPS");
        }
    }

    /// Decrypt a TLS stream with the key log (cached; redone when data or keys change).
    fn ensure_decrypted(&mut self, sid: usize) {
        let Some(k) = &self.keylog else { return };
        let Some(s) = self.streams.streams.get(sid) else { return };
        let quic = s.app == Some("quic");
        let first_client = s.chunks.iter().find(|c| c.from_client).map(|c| c.data.as_slice()).unwrap_or(&[]);
        if !quic && s.app != Some("tls") && !decode::tls::looks_like_tls(first_client) {
            return;
        }
        if let Some(d) = self.decrypted.get(&sid) {
            // While capturing, catch up a few times a second: each update reads only the new data.
            if d.version == s.version || (self.capture.is_some() && d.at.elapsed() < Duration::from_millis(300)) {
                return;
            }
        }
        let live = self.decrypted.remove(&sid).and_then(|d| d.live).filter(|l| l.trimmed == s.trimmed);
        let state = match live {
            Some(live) => advance_decrypting(live, s),
            None => {
                self.dec_serial += 1;
                start_decrypting(s, &k.keys, self.dec_serial)
            }
        };
        self.decrypted.insert(sid, state);
    }

    /// Per-direction traffic graph of a stream, rebuilt when it gains packets.
    fn ensure_stream_spark(&mut self, sid: usize) {
        let Some(s) = self.streams.streams.get(sid) else { return };
        if self.stream_spark.as_ref().is_some_and(|(id, n, _, _)| *id == sid && *n == s.packets.len()) {
            return;
        }
        let (c, sv) = overview::stream_series(&self.packets, s, 48);
        self.stream_spark = Some((sid, s.packets.len(), c, sv));
    }

    // ───────────────────────────── find ─────────────────────────────

    fn find_bar(&mut self, ui: &mut egui::Ui) {
        let mut go: Option<isize> = None;
        let mut close = false;
        ui.horizontal(|ui| {
            section_label(ui, "FIND");
            let edit = egui::TextEdit::singleline(&mut self.find.text)
                .id(egui::Id::unique(FIND_ID))
                .hint_text(match self.find.mode {
                    search::Mode::Text if self.tab == Tab::Streams => "text to find in the conversations",
                    search::Mode::Text => "text to find in packet bytes and the Info column",
                    search::Mode::Hex => "hex bytes, e.g. 16 03 01",
                    search::Mode::Regex => "regular expression, e.g. token=[a-f0-9]+",
                })
                .font(egui::TextStyle::Monospace)
                .desired_width((ui.available_width() * 0.4).clamp(200.0, 520.0));
            let r = ui.add(edit);
            if r.changed() {
                self.find.edited = Some(Instant::now());
            }
            if std::mem::take(&mut self.find.focus) {
                r.request_focus();
            }
            // Keep the cursor in the box until you click elsewhere, press Tab or Escape:
            // views refreshing around it mustn't take it (Ctrl+A would then select the conversation).
            if r.has_focus() {
                self.find.keep_focus = true;
            } else if self.find.keep_focus {
                let left = ui.memory(|m| m.focused().is_some())
                    || ui.input(|i| {
                        i.pointer.any_pressed() || i.pointer.any_down() || i.pointer.any_released() || i.key_pressed(egui::Key::Escape)
                    });
                if left {
                    self.find.keep_focus = false;
                } else {
                    r.request_focus();
                }
            }
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                go = Some(if ui.input(|i| i.modifiers.shift) { -1 } else { 1 });
                r.request_focus();
            }
            if r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
            egui::ComboBox::from_id_salt("find_mode").selected_text(self.find.mode.label()).width(96.0).show_ui(ui, |ui| {
                for m in [search::Mode::Text, search::Mode::Hex, search::Mode::Regex] {
                    ui.selectable_value(&mut self.find.mode, m, m.label());
                }
            });
            ui.add_enabled_ui(self.find.mode != search::Mode::Hex, |ui| {
                ui.checkbox(&mut self.find.case_sensitive, "Match case");
            });
            if ui.add(IconButton::new(Icon::Left, "")).on_hover_text("Previous match (Shift+F3)").clicked() {
                go = Some(-1);
            }
            if ui.add(IconButton::new(Icon::Right, "")).on_hover_text("Next match (F3, Enter)").clicked() {
                go = Some(1);
            }
            // Search once typing pauses, not on every key (Enter and F3 search right away).
            match self.find.edited {
                Some(t) if t.elapsed() < LIVE_FILTER_DELAY => ui.ctx().request_repaint_after(LIVE_FILTER_DELAY.saturating_sub(t.elapsed())),
                _ => {
                    self.find.edited = None;
                    self.refresh_find();
                }
            }
            match (&self.find.error, self.find.results.len()) {
                _ if self.find.edited.is_some() && !self.find.text.is_empty() => {
                    ui.label(RichText::new("searching…").color(theme::WEAK));
                }
                (Some(e), _) => {
                    ui.label(RichText::new(e.as_str()).color(theme::BAD).small());
                }
                (None, 0) if !self.find.text.is_empty() => {
                    ui.label(RichText::new("no matches").color(theme::WEAK));
                }
                (None, n) if n > 0 => {
                    let what = if self.tab == Tab::Streams { "streams" } else { "packets" };
                    let pos = self.find.current.map_or(String::new(), |c| format!("{} of ", c + 1));
                    let mut label = format!("{pos}{n} {what}");
                    // Matches inside the selected stream.
                    let here = self
                        .find
                        .stream_hits
                        .as_ref()
                        .filter(|h| self.tab == Tab::Streams && Some(h.sid) == self.selected_stream && !h.hits.is_empty());
                    if let Some(h) = here {
                        let count = if h.hits.len() >= MAX_STREAM_HITS { format!("{MAX_STREAM_HITS}+") } else { h.hits.len().to_string() };
                        let at = self.find.hit_index.map_or(String::new(), |i| format!("{} of ", i + 1));
                        label.push_str(&format!(" · match {at}{count} in this stream"));
                    }
                    ui.label(RichText::new(label).color(theme::TEXT));
                }
                _ => {}
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(IconButton::new(Icon::Close, "")).on_hover_text("Close (Esc)").clicked() {
                    close = true;
                }
            });
        });
        if let Some(d) = go {
            self.find_go(d);
        }
        if close {
            self.find.open = false;
            self.find.keep_focus = false;
            self.find.stream_hits = None;
            self.find.hit_index = None;
            self.find.packet_scroll = None;
        }
    }

    /// Recompute the matches when the pattern, the tab or the data changed.
    fn refresh_find(&mut self) {
        let key = (
            self.find.text.clone(),
            self.find.mode,
            self.find.case_sensitive,
            self.tab,
            self.filter_gen,
            if self.tab == Tab::Streams { self.visible_streams.len() } else { self.filtered.len() },
            self.decrypted.len(),
        );
        if self.find.key.as_ref() == Some(&key) {
            return;
        }
        // While capturing, don't rescan on every new packet: at most every second.
        let only_grew =
            self.find.key.as_ref().is_some_and(|k| k.0 == key.0 && k.1 == key.1 && k.2 == key.2 && k.3 == key.3 && k.4 == key.4);
        if only_grew && self.capture.is_some() && self.find.key.as_ref().is_some_and(|k| key.5 < k.5 + 2000) {
            return;
        }
        // A new search starts over; the same search over changed data (more
        // packets, another filter, newly decrypted streams) keeps its place.
        let new_search = self.find.key.as_ref().is_none_or(|k| k.0 != key.0 || k.1 != key.1 || k.2 != key.2);
        self.find.key = Some(key);
        self.find.error = None;
        self.find.results.clear();
        self.find.current = None;
        if new_search {
            self.find.pattern = None;
            self.find.stream_hits = None;
            self.find.hit_index = None;
        }
        if self.find.text.is_empty() {
            return;
        }
        let pattern = match self.find.mode {
            search::Mode::Regex => regex::bytes::RegexBuilder::new(&self.find.text)
                .case_insensitive(!self.find.case_sensitive)
                .size_limit(1 << 22)
                .build()
                .map(|re| Pattern::Regex(Box::new(move |h: &[u8]| re.find(h).map(|m| m.start()..m.end()))))
                .map_err(|e| e.to_string().lines().last().unwrap_or("invalid regex").to_string()),
            m => Pattern::new(m, &self.find.text, self.find.case_sensitive),
        };
        let pattern = match pattern {
            Ok(p) => p,
            Err(e) => {
                self.find.error = Some(e);
                return;
            }
        };
        self.find.results = if self.tab == Tab::Streams {
            // Conversations already decrypted are searched as plain text.
            self.visible_streams
                .iter()
                .copied()
                .filter(|&sid| search::stream(view_stream(&self.streams, &self.decrypted, sid), &pattern).is_some())
                .collect()
        } else {
            self.filtered.iter().copied().filter(|&i| search::packet(&self.packets[i], &pattern).is_some()).collect()
        };
        // Keep the selection's position when it still matches.
        let sel = if self.tab == Tab::Streams { self.selected_stream } else { self.selected_packet };
        self.find.current = sel.and_then(|s| self.find.results.iter().position(|&r| r == s));
        self.find.pattern = Some(pattern);
    }

    /// Move to the next (+1) or previous (-1) match and select it. In the
    /// Streams tab this steps through the matches inside the selected stream
    /// first, then on to the next matching stream.
    fn find_go(&mut self, delta: isize) {
        if self.tab == Tab::Overview {
            self.tab = Tab::Packets;
        }
        self.find.edited = None;
        self.refresh_find();
        let n = self.find.results.len();
        if n == 0 {
            return;
        }
        if self.tab == Tab::Streams && self.stream_tab == StreamTab::Messages {
            // In the Messages tab: on to the next message with a match.
            if let Some(sid) = self.selected_stream.filter(|s| self.find.results.contains(s)) {
                if self.step_message_match(sid, delta) {
                    return;
                }
            }
        } else if self.tab == Tab::Streams {
            if let Some(sid) = self.selected_stream.filter(|s| self.find.results.contains(s)) {
                // Step on from a match already shown; matches found just now start at the first.
                let shown = self.find.stream_hits.as_ref().is_some_and(|h| h.sid == sid);
                self.ensure_decrypted(sid);
                self.ensure_stream_hits(sid);
                let m = self.find.stream_hits.as_ref().map_or(0, |h| h.hits.len()) as isize;
                let from = if shown { self.find.hit_index } else { None };
                let next = match from {
                    Some(i) => i as isize + delta,
                    None if delta < 0 => m - 1,
                    None => 0,
                };
                if (0..m).contains(&next) {
                    self.show_stream_hit(next as usize);
                    return;
                }
            }
        }
        let cur = match self.find.current {
            Some(c) => (c as isize + delta).rem_euclid(n as isize) as usize,
            None if delta < 0 => n - 1,
            None => 0,
        };
        self.find.current = Some(cur);
        let target = self.find.results[cur];
        if self.tab == Tab::Streams {
            // Finding goes on in the tab you're in.
            let tab = self.stream_tab;
            self.select_stream(target);
            self.stream_tab = tab;
            self.scroll_stream_row = self.visible_streams.iter().position(|&s| s == target);
            self.ensure_decrypted(target);
            if tab == StreamTab::Messages {
                // From the first (or last) message, also when coming round to the same stream again.
                self.selected_msg = None;
                if self.step_message_match(target, delta) {
                    return;
                }
            }
            self.ensure_stream_hits(target);
            match self.find.stream_hits.as_ref().map_or(0, |h| h.hits.len()) {
                0 => self.find.hit_index = None,
                m => self.show_stream_hit(if delta < 0 { m - 1 } else { 0 }),
            }
        } else {
            self.selected_packet = Some(target);
            self.autoscroll = false;
            self.scroll_packet_row = self.filtered.binary_search(&target).ok();
            // Show where it matched: the Hex tab, scrolled to the first match.
            self.find.packet_scroll = None;
            let hit = self.find.pattern.as_ref().and_then(|pat| search::packet(&self.packets[target], pat));
            if let Some(PacketHit::Bytes(r)) = hit {
                self.find.packet_scroll = Some((target, r.start, 2));
                self.packet_tab = PacketTab::Hex;
            }
        }
    }

    /// In the Messages tab, select the next (+1) or previous (-1) listed message
    /// of stream `sid` with a Find match, after the selected one (or the first /
    /// last when none is selected). False when there's none in that direction.
    fn step_message_match(&mut self, sid: usize, delta: isize) -> bool {
        self.ensure_msg_cache(sid);
        self.ensure_msg_filtered();
        let (Some(c), Some(pat)) = (self.msg_cache.as_ref(), self.find.pattern.as_ref()) else { return false };
        let rows = &self.msg_filtered;
        let current = self.selected_msg.and_then(|mi| rows.iter().position(|&r| r == mi));
        let hit = |&row: &usize| pat.find(c.list.bytes(&c.list.messages[rows[row]])).is_some();
        let next = if delta < 0 {
            (0..current.unwrap_or(rows.len())).rev().find(hit)
        } else {
            (current.map_or(0, |r| r + 1)..rows.len()).find(hit)
        };
        let Some(row) = next else { return false };
        let mi = rows[row];
        let view = message_view(&c.list.messages[mi], c.list.bytes(&c.list.messages[mi]));
        self.selected_msg = Some(mi);
        self.scroll_msg_row = Some(row);
        // JSON for JSON; otherwise the text, where the match can be read (Hex stays Hex).
        if self.msg_tab != MsgTab::Hex {
            self.msg_tab = if view == MsgTab::Json { MsgTab::Json } else { MsgTab::Text };
        }
        true
    }

    /// Whether to scroll to the current stream match this frame (and ask for the next frame while one is left).
    fn take_scroll_frame(&mut self, ctx: &egui::Context) -> bool {
        if self.find.scroll_frames == 0 {
            return false;
        }
        self.find.scroll_frames -= 1;
        if self.find.scroll_frames > 0 {
            ctx.request_repaint();
        }
        true
    }

    /// Make stream match `i` the current one, in the Conversation (or Hex) tab, scrolled into view.
    fn show_stream_hit(&mut self, i: usize) {
        self.find.hit_index = Some(i);
        self.find.scroll_frames = 2;
        // The Messages tab shows the matching message instead (see `step_message_match`).
        if self.stream_tab == StreamTab::Decoded {
            self.stream_tab = StreamTab::Conversation;
        }
    }

    /// Every match of the Find pattern in stream `sid` (its decrypted copy when there is one).
    fn ensure_stream_hits(&mut self, sid: usize) {
        let s = view_stream(&self.streams, &self.decrypted, sid);
        let Some(pat) = self.find.pattern.as_ref().filter(|_| self.find.open) else {
            if self.find.stream_hits.take().is_some() {
                self.find.hit_index = None;
            }
            return;
        };
        if let Some(h) = self.find.stream_hits.as_ref().filter(|h| h.sid == sid) {
            // While capturing, the stream grows every frame: search it again at most once a second.
            if h.version == s.version || (self.capture.is_some() && !rebuild_due(h.at, h.cost, Duration::from_secs(1))) {
                return;
            }
        }
        let started = Instant::now();
        let hits = search::stream_hits(s, pat, MAX_STREAM_HITS);
        if self.find.stream_hits.as_ref().is_none_or(|h| h.sid != sid) {
            self.find.hit_index = None;
        } else if let Some(i) = self.find.hit_index {
            // The stream grew or was decrypted: keep the position while it still exists.
            self.find.hit_index = (i < hits.len()).then_some(i);
        }
        let first = self.find.hit_index.is_none() && !hits.is_empty();
        self.find.stream_hits = Some(StreamHits { sid, version: s.version, at: Instant::now(), cost: started.elapsed(), hits });
        if first {
            // Like a browser's find: the first match becomes current and is shown.
            self.show_stream_hit(0);
        }
    }

    fn ensure_stream_cache(&mut self, sid: usize) {
        let s = view_stream(&self.streams, &self.decrypted, sid);
        if let Some(c) = self.stream_cache.as_ref().filter(|c| c.sid == sid) {
            if c.version == s.version || (self.capture.is_some() && !rebuild_due(c.built_at, c.cost, Duration::from_millis(500))) {
                return;
            }
        }
        let started = Instant::now();
        let decoded = decode::decode_stream(s, inflate);
        self.stream_cache = Some(StreamCache { sid, version: s.version, decoded, built_at: Instant::now(), cost: started.elapsed() });
    }

    /// The Conversation tab's rows for stream `sid`, wrapped at `cols` columns.
    fn ensure_conv_cache(&mut self, ctx: &egui::Context, sid: usize, cols: usize) {
        let s = view_stream(&self.streams, &self.decrypted, sid);
        let source = view_source(&self.streams, &self.decrypted, sid);
        let compact = self.compact_binary;
        if !self.conv_cache.as_ref().is_some_and(|c| c.sid == sid && c.source == source && c.rows.compact() == compact) {
            let mut rows = convview::Rows::new(cols, compact);
            rows.update(s.chunks.len(), |i| (s.chunks[i].gap_before, s.chunks[i].data.as_slice()));
            self.conv_cache = Some(ConvCache { sid, source, version: s.version, rows, resize: None });
            return;
        }
        let c = self.conv_cache.as_mut().expect("checked above");
        if c.rows.cols() != cols {
            // Wrapping a big conversation again takes a moment: do it once the width settles.
            let big = s.chunks.iter().map(|c| c.data.len()).sum::<usize>() > CONV_RESIZE_SETTLE_BYTES;
            let settled = c.resize.is_some_and(|(w, at)| w == cols && at.elapsed() >= Duration::from_millis(150));
            if !big || settled {
                c.rows = convview::Rows::new(cols, compact);
                c.version = s.version.wrapping_sub(1);
                c.resize = None;
            } else {
                if c.resize.is_none_or(|(w, _)| w != cols) {
                    c.resize = Some((cols, Instant::now()));
                }
                ctx.request_repaint_after(Duration::from_millis(150));
            }
        } else {
            c.resize = None;
        }
        if c.version != s.version {
            c.rows.update(s.chunks.len(), |i| (s.chunks[i].gap_before, s.chunks[i].data.as_slice()));
            c.version = s.version;
        }
    }

    fn ensure_hex_rows(&mut self, sid: usize) {
        let s = view_stream(&self.streams, &self.decrypted, sid);
        let source = view_source(&self.streams, &self.decrypted, sid);
        if !self.hex_rows.as_ref().is_some_and(|h| h.sid == sid && h.source == source) {
            self.hex_rows = Some(HexRows { sid, source, version: s.version.wrapping_sub(1), index: convview::HexIndex::default() });
        }
        let h = self.hex_rows.as_mut().expect("set above");
        if h.version != s.version {
            h.index.update(s.chunks.len(), |i| (s.chunks[i].from_client, s.chunks[i].data.len()));
            h.version = s.version;
        }
    }

    fn stream_detail(&mut self, ui: &mut egui::Ui) {
        let Some(sid) = self.selected_stream.filter(|&s| s < self.streams.streams.len()) else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Select a stream to see the merged conversation.").color(theme::WEAK));
            });
            return;
        };
        let mut show_packets = false;
        let mut copy = false;
        let mut copy_curl = false;
        let mut save: Option<SaveKind> = None;
        let mut health_filter: Option<String> = None;
        self.ensure_stream_spark(sid);
        self.ensure_decrypted(sid);
        self.ensure_stream_hits(sid);
        {
            let s = &self.streams.streams[sid];
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("Stream #{sid}")).strong().size(15.0));
                chip(ui, s.proto_name(), theme::TEXT);
                if let Some(app) = s.app {
                    chip(ui, app.to_ascii_uppercase(), theme::proto_color(app));
                }
                ui.add(IconButton::label(Icon::Right, RichText::new(format!("client {}", s.client_label())).color(theme::CLIENT)));
                ui.add(IconButton::label(Icon::Swap, "").icon_color(theme::WEAK));
                ui.add(IconButton::label(Icon::Left, RichText::new(format!("server {}", s.server_label())).color(theme::SERVER)));
                let n = self.names_for(Some(s.server.0));
                if !n.is_empty() {
                    ui.label(RichText::new(format!("({n})")).color(theme::WEAK));
                }
                ui.label(
                    RichText::new(format!(
                        "· {} packets · {} sent · {} received",
                        s.packets.len(),
                        human_bytes(s.bytes_client),
                        human_bytes(s.bytes_server)
                    ))
                    .color(theme::WEAK),
                );
                if s.pending_bytes() > 0 {
                    chip(ui, format!("{} waiting for a missing segment", human_bytes(s.pending_bytes() as u64)), theme::WARN);
                }
                if let Some(n) = &s.process {
                    chip(ui, format!("program: {n}"), theme::ACCENT2);
                }
                match self.decrypted.get(&sid).map(|d| &d.result) {
                    Some(Ok(info)) => {
                        chip(ui, "decrypted", theme::GOOD).on_hover_text(info.as_str());
                    }
                    Some(Err(e)) => {
                        let (short, advice) = tlsdec::explain(e);
                        let hover = if advice.is_empty() { e.clone() } else { format!("{e}\n\n{advice}") };
                        chip(ui, format!("not decrypted: {short}"), theme::WARN).on_hover_text(hover);
                    }
                    None if matches!(s.app, Some("tls" | "quic")) => {
                        chip(ui, "encrypted · no key log", theme::WEAK)
                            .on_hover_text("Load a TLS key log (HTTPS keys ▾) to read this connection. Browsers log the keys of QUIC (HTTP/3) connections there too.");
                    }
                    None => {}
                }
            });
            stream_health_row(ui, sid, s, self.stream_spark.as_ref(), &mut health_filter);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.stream_tab, StreamTab::Messages, "Messages")
                    .on_hover_text("The stream split into individual messages, with embedded JSON parsed");
                ui.selectable_value(&mut self.stream_tab, StreamTab::Conversation, "Conversation");
                ui.selectable_value(&mut self.stream_tab, StreamTab::Decoded, "Decoded").on_hover_text("HTTP, DNS and TLS decoding");
                ui.selectable_value(&mut self.stream_tab, StreamTab::Hex, "Hex");
                if self.stream_tab == StreamTab::Conversation {
                    ui.separator();
                    ui.checkbox(&mut self.compact_binary, "Collapse binary")
                        .on_hover_text("Show runs of non-text bytes as ‹N bytes› so the readable parts stand out");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.menu_button("Save ▾", |ui| {
                        if ui.button("Conversation as text…").clicked() {
                            save = Some(SaveKind::Text);
                            ui.close();
                        }
                        if ui.button("Client → server bytes…").clicked() {
                            save = Some(SaveKind::Client);
                            ui.close();
                        }
                        if ui.button("Server → client bytes…").clicked() {
                            save = Some(SaveKind::Server);
                            ui.close();
                        }
                        if ui.button("Message list…").clicked() {
                            save = Some(SaveKind::Messages);
                            ui.close();
                        }
                        if ui.button("Messages as JSON…").on_hover_text("Every message with its decoded JSON, text or hex").clicked() {
                            save = Some(SaveKind::MessagesJson);
                            ui.close();
                        }
                        if ui
                            .button("HTTP as HAR…")
                            .on_hover_text("Its HTTP requests and responses, for browser developer tools, Postman, Fiddler, …")
                            .clicked()
                        {
                            save = Some(SaveKind::Har);
                            ui.close();
                        }
                    });
                    if ui.button("Copy").on_hover_text("Copy the whole conversation (or decoded view) as text").clicked() {
                        copy = true;
                    }
                    if matches!(view_stream(&self.streams, &self.decrypted, sid).app, Some("http" | "http2" | "h3"))
                        && ui
                            .button("Copy as curl")
                            .on_hover_text("Copy each HTTP request as a curl command (bash / zsh quoting)")
                            .clicked()
                    {
                        copy_curl = true;
                    }
                    if ui.button("Show packets").on_hover_text(format!("Set the display filter to stream == {sid}")).clicked() {
                        show_packets = true;
                    }
                });
            });
        }
        // Where the line under the tabs is: the Messages tab's dividing line starts there.
        let line_y = ui.separator().rect.center().y;

        if let Some(f) = health_filter {
            self.set_filter(f);
            self.tab = Tab::Packets;
            return;
        }
        if show_packets {
            self.set_filter(format!("stream == {sid}"));
            self.tab = Tab::Packets;
            return;
        }
        let first_ts = self.first_ts.unwrap_or(0.0);
        if copy {
            let s = view_stream(&self.streams, &self.decrypted, sid);
            let text = match self.stream_tab {
                StreamTab::Decoded => sections_text(&decode::decode_stream(s, inflate)),
                StreamTab::Hex => conversation_text(s, true, first_ts),
                StreamTab::Messages => self.msg_cache.as_ref().filter(|c| c.sid == sid).map(messages_text).unwrap_or_default(),
                StreamTab::Conversation => conversation_text(s, false, first_ts),
            };
            ui.ctx().copy_text(text);
            self.status = Status::new(StatusKind::Done, "Copied to clipboard");
        }
        if copy_curl {
            let raw = &self.streams.streams[sid];
            let https = raw.app == Some("tls") || raw.server.1 == 443;
            let s = view_stream(&self.streams, &self.decrypted, sid);
            let cmds: Vec<String> = if s.app == Some("h3") {
                decode::h3::requests(s).iter().filter_map(|m| decode::curl::command(m, true, &s.server_label())).collect()
            } else {
                let side = |client: bool| -> Vec<u8> {
                    s.chunks.iter().filter(|c| c.from_client == client).flat_map(|c| c.data.iter().copied()).collect()
                };
                decode::curl::commands(&side(true), &side(false), https, &s.server_label())
            };
            if cmds.is_empty() {
                self.status = Status::new(StatusKind::Warn, "No HTTP requests in this conversation");
            } else {
                let n = cmds.len();
                ui.ctx().copy_text(cmds.join("\n\n"));
                self.status = Status::new(StatusKind::Done, format!("Copied {n} request{} as curl", if n == 1 { "" } else { "s" }));
            }
        }
        if let Some(kind) = save {
            self.save_stream_as(sid, kind);
        }

        match self.stream_tab {
            StreamTab::Messages => self.messages_view(ui, sid, line_y),
            StreamTab::Hex => {
                self.ensure_hex_rows(sid);
                let scroll = self.take_scroll_frame(ui.ctx());
                let h = self.hex_rows.as_ref().expect("built above");
                let s = view_stream(&self.streams, &self.decrypted, sid);
                if s.chunks.is_empty() {
                    ui.label(RichText::new("No payload in this stream yet.").color(theme::WEAK));
                } else {
                    // Find matches as global byte ranges; the current one is scrolled to.
                    let hits = self.find.stream_hits.as_ref().filter(|x| x.sid == sid).map_or(&[][..], |x| x.hits.as_slice());
                    let current = self.find.hit_index;
                    let marks: Vec<(std::ops::Range<usize>, bool)> = hits
                        .iter()
                        .enumerate()
                        .filter_map(|(i, (c, r))| {
                            let b = *h.index.base.get(*c)?;
                            Some((b + r.start..b + r.end, current == Some(i)))
                        })
                        .collect();
                    let scroll_row = current.filter(|_| scroll).and_then(|i| hits.get(i)).and_then(|(c, r)| h.index.row_of(*c, r.start));
                    let header = |ci: usize| chunk_header(s, &s.chunks[ci], first_ts).trim_end().to_string();
                    let id = egui::Id::unique(("stream_hex", sid));
                    hexview::stream_hex(ui, id, &s.chunks, &h.index, &header, &marks, scroll_row);
                }
            }
            StreamTab::Decoded => {
                self.ensure_stream_cache(sid);
                let cache = self.stream_cache.as_ref().expect("built above");
                let hl = find_highlight(&self.find);
                egui::ScrollArea::vertical().id_salt(("stream_scroll", sid, true)).auto_shrink([false, false]).show(ui, |ui| {
                    if cache.decoded.is_empty() {
                        ui.label(
                            RichText::new(
                                "No HTTP, DNS or TLS here. Open the Messages tab: it splits custom protocols \
                                     into messages and parses any embedded JSON.",
                            )
                            .color(theme::WEAK),
                        );
                    } else {
                        show_sections(ui, &cache.decoded, "stream", &mut self.json_as_text, hl);
                    }
                });
            }
            StreamTab::Conversation => {
                if view_stream(&self.streams, &self.decrypted, sid).chunks.is_empty() {
                    ui.label(RichText::new("No payload in this stream yet (only handshakes / ACKs).").color(theme::WEAK));
                    return;
                }
                // The font is monospaced: one character's width gives the columns, its height the row height.
                let font = conv_font();
                let (row_h, char_w) = ui.ctx().fonts_mut(|f| (f.row_height(&font), f.glyph_width(&font, 'M')));
                let cols = ((ui.available_width() - 16.0) / char_w.max(1.0)).floor().max(16.0) as usize;
                self.ensure_conv_cache(ui.ctx(), sid, cols);
                let scroll = self.take_scroll_frame(ui.ctx());
                let s = view_stream(&self.streams, &self.decrypted, sid);
                let rows = &self.conv_cache.as_ref().expect("built above").rows;
                let hits = self.find.stream_hits.as_ref().filter(|h| h.sid == sid).map_or(&[][..], |h| h.hits.as_slice());
                let current = self.find.hit_index;
                let mut area = egui::ScrollArea::vertical().id_salt(("stream_scroll", sid, false)).auto_shrink([false, false]);
                // Put the current Find match a third of the way down the view.
                if let Some(row) = current.filter(|_| scroll).and_then(|i| hits.get(i)).and_then(|(c, r)| rows.row_of(*c, r.start)) {
                    area = area.vertical_scroll_offset((row as f32 * row_h - ui.available_height() / 3.0).max(0.0));
                }
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    area.show_rows(ui, row_h, rows.rows.len(), |ui, range| {
                        let (left, top, width) = (ui.max_rect().left(), ui.max_rect().top(), ui.max_rect().width());
                        for (k, row) in rows.rows[range].iter().enumerate() {
                            let job = conversation_row(s, row, self.compact_binary, first_ts, hits, current, &font);
                            if job.is_empty() {
                                continue;
                            }
                            // Each row in its own slot, so one taller glyph can't push the rest down.
                            let rect = Rect::from_min_size(pos2(left, top + k as f32 * row_h), vec2(width, row_h));
                            let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
                            ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                                ui.add(egui::Label::new(galley).selectable(true));
                            });
                        }
                    });
                });
            }
        }
    }

    // ───────────────────────────── UI: messages ─────────────────────────────

    fn ensure_msg_cache(&mut self, sid: usize) {
        let s = view_stream(&self.streams, &self.decrypted, sid);
        if let Some(c) = &self.msg_cache {
            if c.sid == sid
                && (c.version == s.version || (self.capture.is_some() && !rebuild_due(c.built_at, c.cost, Duration::from_secs(1))))
            {
                return;
            }
        }
        let started = Instant::now();
        let list = frames::split_stream(s, inflate, raw_inflater);
        self.msg_cache = Some(MsgCache { sid, version: s.version, list, built_at: Instant::now(), cost: started.elapsed() });
        self.msg_filter_key = None;
    }

    fn ensure_msg_filtered(&mut self) {
        let Some(c) = &self.msg_cache else { return };
        let key = (self.msg_search.clone(), c.sid, c.version);
        if self.msg_filter_key.as_ref() == Some(&key) {
            return;
        }
        let messages = &c.list.messages;
        let text = self.msg_search.trim();
        self.msg_values.clear();
        // Starting with "." it's a JSON query: keep the messages it finds something in, and show what.
        self.msg_query = text.starts_with('.').then(|| jq::Query::parse(text));
        if let Some(Ok(query)) = &self.msg_query {
            self.msg_filtered.clear();
            for (i, m) in messages.iter().enumerate() {
                let mut found: Vec<String> = Vec::new();
                for (_, doc) in c.list.documents(m, inflate) {
                    found.extend(query.run(&doc).iter().filter(|v| jq::truthy(v)).map(|v| v.preview(120)));
                }
                if !found.is_empty() {
                    self.msg_filtered.push(i);
                    self.msg_values.push(found.join("  ·  "));
                }
            }
        } else {
            let q = if self.msg_query.is_some() { String::new() } else { text.to_lowercase() };
            let type_q: Option<u32> = q.trim_start_matches("type").trim().parse().ok();
            let needle = Pattern::new(search::Mode::Text, text, false).ok().filter(|_| !q.is_empty());
            self.msg_filtered = messages
                .iter()
                .enumerate()
                // The whole message is searched (decompressed, unmasked), not just the shortened preview.
                .filter(|(_, m)| {
                    q.is_empty()
                        || type_q.is_some_and(|t| m.type_id == Some(t))
                        || m.preview.to_lowercase().contains(&q)
                        || needle.as_ref().is_some_and(|p| p.find(c.list.bytes(m)).is_some())
                })
                .map(|(i, _)| i)
                .collect();
        }
        self.msg_filter_key = Some(key);
        // The selected message's query results are worked out again.
        if let Some(d) = self.msg_detail.as_mut() {
            d.query = None;
        }
    }

    fn ensure_msg_detail(&mut self, mi: usize) {
        let Some(c) = &self.msg_cache else { return };
        let key = (c.sid, c.version, mi);
        if self.msg_detail.as_ref().is_some_and(|d| d.key == key) {
            return;
        }
        let Some(m) = c.list.messages.get(mi) else { return };
        let buf = &c.list.buf(m.from_client).data;
        let bytes = &buf[m.range.clone()];
        let mut docs: Vec<(usize, Json)> =
            m.json.iter().filter_map(|r| decode::json::parse(&buf[r.clone()]).map(|j| (r.start - m.range.start, j))).collect();
        let mut format = None;
        if docs.is_empty() && m.format.is_some() {
            let skip = m.body_start();
            if let Some((name, j)) = decode::formats::detect(bytes.get(skip..).unwrap_or(&[]), inflate) {
                format = Some(name);
                docs.push((skip, j));
            }
        }
        let mut spans = Vec::new();
        if m.header_len > 0 {
            spans.push(Span { range: 0..m.header_len, color: theme::LAYER_COLORS[0], label: "length".into() });
            if m.type_id.is_some() {
                let w = if m.header_len == 4 { 4 } else { 2 };
                spans.push(Span { range: m.header_len..m.header_len + w, color: theme::LAYER_COLORS[2], label: "type".into() });
            }
        }
        for r in &m.json {
            spans.push(Span { range: r.start - m.range.start..r.end - m.range.start, color: theme::LAYER_COLORS[3], label: "JSON".into() });
        }
        let text = decode::text_view(&bytes[..bytes.len().min(MESSAGE_TEXT_LIMIT)]);
        let strings = frames::strings(bytes, 4, 2000);
        let has_json = !docs.is_empty();
        self.msg_detail = Some(MsgDetail { key, docs, query: None, format, pretty: None, text, strings, spans });
        if !has_json && self.msg_tab == MsgTab::Json {
            self.msg_tab = MsgTab::Strings;
        }
    }

    /// The message list beside the selected message. `line_y`: the line above, which the dividing line joins.
    fn messages_view(&mut self, ui: &mut egui::Ui, sid: usize, line_y: f32) {
        self.ensure_msg_cache(sid);
        self.ensure_msg_filtered();
        let first_ts = self.first_ts.unwrap_or(0.0);
        let mut clicked: Option<(usize, MsgTab)> = None;
        let scroll_row = self.scroll_msg_row.take();
        let mut search_changed = false;
        {
            let cache = self.msg_cache.as_ref().expect("built above");
            let list = &cache.list;
            // The message on the right always keeps room of its own.
            let width = ui.available_width();
            let panel = egui::Panel::left("msg_list")
                .resizable(true)
                .show_separator_line(false)
                .default_size((width * 0.45).max(320.0))
                .size_range(260.0..=(width - 300.0).max(260.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("{} messages", list.messages.len())).strong());
                        if let Some(label) = &list.label {
                            chip(ui, label.as_str(), theme::ACCENT2)
                                .on_hover_text("Messages are unmasked, joined from fragments and decompressed");
                        }
                        for (who, f, col) in [("client", list.framing[0], theme::CLIENT), ("server", list.framing[1], theme::SERVER)] {
                            if list.label.is_some() {
                                break;
                            }
                            match f {
                                Some(f) => {
                                    chip(ui, format!("{who}: framed"), col).on_hover_text(f.describe());
                                }
                                None => {
                                    chip(ui, format!("{who}: per packet"), theme::WEAK)
                                        .on_hover_text("No length-prefix framing detected; each TCP chunk / datagram is one message");
                                }
                            }
                        }
                    });
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.msg_search)
                            .hint_text("search previews, a type number, or a JSON query like .user.id")
                            .desired_width(f32::INFINITY),
                    );
                    let r = r.on_hover_text(
                        "A search starting with \".\" is a JSON query, as in jq: .user.id   .items[0]   .items[].price   \
                         .items[] | select(.price > 10) | .name   ..|.token?\n\
                         Only messages with a result are listed, and the Preview column shows the results.",
                    );
                    search_changed = r.changed();
                    if let Some(Err(e)) = &self.msg_query {
                        ui.label(RichText::new(format!("JSON query: {e}")).small().color(theme::WARN));
                    }
                    ui.push_id("msg_table", |ui| {
                        ui.style_mut().interaction.selectable_labels = false;
                        let mut table = TableBuilder::new(ui);
                        if let Some(row) = scroll_row {
                            table = table.scroll_to_row(row, Some(egui::Align::Center));
                        }
                        table
                            .striped(true)
                            .resizable(true)
                            .sense(egui::Sense::click())
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::initial(44.0).at_least(30.0))
                            .column(Column::initial(20.0).at_least(16.0))
                            .column(Column::initial(78.0).at_least(50.0))
                            .column(Column::initial(62.0).at_least(40.0))
                            .column(Column::initial(46.0).at_least(30.0))
                            .column(Column::remainder().clip(true))
                            .min_scrolled_height(0.0)
                            .header(20.0, |mut h| {
                                for t in ["#", "", "Time", "Size", "Type", "Preview"] {
                                    h.col(|ui| {
                                        ui.label(RichText::new(t).strong().color(theme::ACCENT));
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(20.0, self.msg_filtered.len(), |mut row| {
                                    let mi = self.msg_filtered[row.index()];
                                    let m = &list.messages[mi];
                                    let col = if m.from_client { theme::CLIENT } else { theme::SERVER };
                                    row.set_selected(self.selected_msg == Some(mi));
                                    row.col(|ui| {
                                        ui.label(RichText::new((mi + 1).to_string()).color(theme::WEAK));
                                    });
                                    row.col(|ui| {
                                        ui.add(IconButton::label(if m.from_client { Icon::Right } else { Icon::Left }, "").icon_color(col));
                                    });
                                    row.col(|ui| {
                                        ui.label(format!("{:.3}", m.ts - first_ts));
                                    });
                                    row.col(|ui| {
                                        ui.label(human_bytes(m.len() as u64));
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(m.type_id.map(|t| t.to_string()).unwrap_or_default()).color(theme::ACCENT));
                                    });
                                    let value = self.msg_values.get(row.index());
                                    row.col(|ui| {
                                        let t = match value {
                                            Some(v) => RichText::new(v).color(theme::ACCENT2),
                                            None => RichText::new(&m.preview).color(if m.json.is_empty() {
                                                theme::TEXT
                                            } else {
                                                theme::JSON_STR
                                            }),
                                        };
                                        ui.add(egui::Label::new(t).truncate());
                                    });
                                    if row.response().clicked() {
                                        clicked = Some((mi, message_view(m, list.bytes(m))));
                                    }
                                });
                            });
                    });
                });
            // The dividing line, from the line under the tabs down.
            let r = panel.response.rect;
            ui.painter().vline(r.right(), line_y.min(r.top())..=r.bottom(), ui.visuals().widgets.noninteractive.bg_stroke);
        }
        if search_changed {
            ui.ctx().request_repaint();
        }
        if let Some((mi, view)) = clicked {
            self.selected_msg = Some(mi);
            // JSON when there's some; otherwise leave the JSON tab for the text or the strings.
            if view == MsgTab::Json || self.msg_tab == MsgTab::Json {
                self.msg_tab = view;
            }
        }
        egui::CentralPanel::default().show(ui, |ui| self.message_detail(ui, first_ts));
    }

    fn message_detail(&mut self, ui: &mut egui::Ui, first_ts: f64) {
        // Keep everything inside the panel: a narrow panel must not grow taller (and push the conversation list away).
        ui.set_max_width(ui.available_width());
        let Some(mi) = self.selected_msg else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Select a message to see its JSON, strings, text and hex.").color(theme::WEAK));
            });
            return;
        };
        self.ensure_msg_detail(mi);
        // The JSON query from the search box, run on this message's documents.
        if let (Some(Ok(query)), Some(d)) = (&self.msg_query, self.msg_detail.as_mut()) {
            let text = self.msg_search.trim();
            if d.query.as_ref().is_none_or(|(t, _)| t != text) {
                let results: Vec<String> =
                    d.docs.iter().flat_map(|(_, doc)| query.run(doc).iter().map(|v| v.pretty()).collect::<Vec<_>>()).collect();
                d.query = Some((text.to_string(), results));
            }
        }
        let query_results = self.msg_query.as_ref().is_some_and(|q| q.is_ok());
        if self.json_as_text && self.msg_tab == MsgTab::Json {
            if let Some(d) = self.msg_detail.as_mut().filter(|d| d.pretty.is_none()) {
                d.pretty = Some(d.docs.iter().map(|(_, j)| j.pretty()).collect());
            }
        }
        // Highlight the Find text, or else what the message list is searched for.
        let search_text = self.msg_search.trim();
        let list_search = Pattern::new(search::Mode::Text, search_text, false).ok().filter(|_| !search_text.starts_with('.'));
        let hl = find_highlight(&self.find)
            .or_else(|| list_search.as_ref().map(|pattern| Highlight { pattern, stamp: text_stamp(&search_text) }));
        let (Some(cache), Some(detail)) = (self.msg_cache.as_ref(), self.msg_detail.as_ref()) else { return };
        let Some(m) = cache.list.messages.get(mi) else { return };
        let bytes = cache.list.bytes(m);
        let mut copy: Option<String> = None;

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Message #{}", mi + 1)).strong().size(15.0));
            if m.from_client {
                chip(ui, "client → server", theme::CLIENT);
            } else {
                chip(ui, "server → client", theme::SERVER);
            }
            if let Some(t) = m.type_id {
                chip(ui, format!("type {t} (0x{t:x})"), theme::ACCENT);
            }
            ui.label(RichText::new(format!("+{:.3}s · {}", m.ts - first_ts, human_bytes(m.len() as u64))).color(theme::WEAK));
            if m.partial {
                chip(ui, "partial", theme::WARN).on_hover_text("Not all of this message has been captured (yet)");
            }
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.msg_tab, MsgTab::Json, format!("JSON ({})", detail.docs.len()));
            ui.selectable_value(&mut self.msg_tab, MsgTab::Strings, format!("Strings ({})", detail.strings.len()));
            ui.selectable_value(&mut self.msg_tab, MsgTab::Text, "Text");
            ui.selectable_value(&mut self.msg_tab, MsgTab::Hex, "Hex");
            if self.msg_tab == MsgTab::Json && !detail.docs.is_empty() {
                ui.separator();
                ui.selectable_value(&mut self.json_as_text, false, "Tree");
                ui.selectable_value(&mut self.json_as_text, true, "Text");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy").clicked() {
                    copy = Some(match self.msg_tab {
                        MsgTab::Json => match (&detail.query, &detail.pretty) {
                            (Some((_, results)), _) if query_results => results.join("\n"),
                            (_, Some(p)) => p.join("\n\n"),
                            _ => detail.docs.iter().map(|(_, j)| j.pretty()).collect::<Vec<_>>().join("\n\n"),
                        },
                        MsgTab::Strings => detail.strings.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>().join("\n"),
                        MsgTab::Text => decode::text_view(bytes),
                        MsgTab::Hex => decode::hexdump(bytes, usize::MAX),
                    });
                }
            });
        });
        ui.separator();
        match self.msg_tab {
            MsgTab::Hex => hexview::hex_view(ui, egui::Id::unique(("msg_hex", cache.sid, mi)), bytes, &detail.spans, None),
            tab => {
                egui::ScrollArea::both().id_salt(("msg_scroll", tab as u8)).auto_shrink([false, false]).show(ui, |ui| match tab {
                    MsgTab::Json => {
                        if detail.docs.is_empty() {
                            ui.label(RichText::new("No JSON found in this message.").color(theme::WEAK));
                        }
                        if let Some((text, results)) = detail.query.as_ref().filter(|_| query_results && !detail.docs.is_empty()) {
                            ui.label(
                                RichText::new(format!("{text}  →  {} result{}", results.len(), if results.len() == 1 { "" } else { "s" }))
                                    .strong()
                                    .color(theme::ACCENT2),
                            );
                            for r in results.iter().take(1000) {
                                mono(ui, r);
                            }
                            if results.len() > 1000 {
                                ui.label(
                                    RichText::new(format!("… and {} more (Copy gives all of them)", results.len() - 1000))
                                        .color(theme::WEAK),
                                );
                            }
                            ui.separator();
                        }
                        if let Some(f) = detail.format {
                            ui.horizontal(|ui| {
                                chip(ui, format!("decoded from {f}"), theme::ACCENT2);
                                if f == "Protobuf" {
                                    ui.label(
                                        RichText::new("field numbers as keys; without the schema, types are guessed")
                                            .small()
                                            .color(theme::WEAK),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                        }
                        for (k, (off, doc)) in detail.docs.iter().enumerate() {
                            if detail.docs.len() > 1 {
                                ui.label(RichText::new(format!("JSON document {} · at byte {off}", k + 1)).color(theme::WEAK));
                            }
                            if self.json_as_text {
                                match detail.pretty.as_ref().and_then(|p| p.get(k)) {
                                    Some(text) => mono_marked(ui, text, hl),
                                    None => mono_marked(ui, &doc.pretty(), hl),
                                }
                            } else {
                                json_tree(ui, egui::Id::unique(("msg_json", cache.sid, mi, k)), doc, hl);
                            }
                            ui.add_space(8.0);
                        }
                    }
                    MsgTab::Strings => {
                        egui::Grid::new("msg_strings").num_columns(2).striped(true).spacing([14.0, 3.0]).show(ui, |ui| {
                            for (off, s) in &detail.strings {
                                ui.label(RichText::new(format!("{off:>6}")).monospace().color(theme::WEAK));
                                ui.add(egui::Label::new(RichText::new(s).monospace()).wrap());
                                ui.end_row();
                            }
                        });
                    }
                    _ => mono_marked(ui, &detail.text, hl),
                });
            }
        }
        if let Some(c) = copy {
            ui.ctx().copy_text(c);
            self.status = Status::new(StatusKind::Done, "Copied to clipboard");
        }
    }
}

/// Small-caps label at the start of a toolbar row.
/// One key drawn as a keycap.
fn keycap(ui: &mut egui::Ui, key: &str) {
    let galley = ui.ctx().fonts_mut(|f| f.layout_no_wrap(key.to_string(), FontId::monospace(12.5), theme::TEXT));
    let size = vec2((galley.size().x + 14.0).max(24.0), 22.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect.translate(vec2(0.0, 2.0)), CornerRadius::same(5), rgba(0, 0, 0, 110));
    p.rect(
        rect,
        CornerRadius::same(5),
        rgba(255, 255, 255, 18),
        egui::Stroke::new(1.0_f32, rgba(255, 255, 255, 56)),
        egui::StrokeKind::Inside,
    );
    p.galley(rect.center() - galley.size() / 2.0, galley, theme::TEXT);
}

/// A key combination such as "Ctrl+Shift+F3" as keycaps.
fn key_combo(ui: &mut egui::Ui, combo: &str) {
    for (i, k) in combo.split('+').enumerate() {
        if i > 0 {
            ui.label(RichText::new("+").small().color(theme::WEAK));
        }
        keycap(ui, k);
    }
}

fn section_label(ui: &mut egui::Ui, text: &str) {
    ui.add_sized([64.0, 22.0], egui::Label::new(RichText::new(text).small().strong().color(theme::ACCENT)));
}

/// Heading inside the filter builder.
fn section(ui: &mut egui::Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).small().strong().color(theme::ACCENT));
}

/// A rounded panel with a title.
fn card<R>(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::default()
        .fill(theme::CARD)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().color(theme::TEXT));
            ui.add_space(4.0);
            add(ui)
        })
        .inner
}

fn stat_card(ui: &mut egui::Ui, title: &str, value: &str) {
    egui::Frame::default().fill(theme::CARD).corner_radius(CornerRadius::same(12)).inner_margin(egui::Margin::symmetric(14, 10)).show(
        ui,
        |ui| {
            ui.set_min_width(130.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).small().color(theme::WEAK));
                ui.label(RichText::new(value).size(20.0).strong().color(theme::TEXT));
            });
        },
    );
}

/// A clickable row with a proportional bar behind the label.
/// Small line graph(s) of values over time, scaled to the largest series.
/// A drop-down menu that stays open while its radio buttons and checkboxes are
/// clicked (plain menus close on any click inside them).
fn sticky_menu<R>(ui: &mut egui::Ui, label: &str, add_contents: impl FnOnce(&mut egui::Ui) -> R) {
    let config = egui::containers::menu::MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    egui::containers::menu::MenuButton::new(label).config(config).ui(ui, add_contents);
}

fn sparkline(p: &egui::Painter, rect: Rect, series: &[(&[u64], Color32)]) {
    let max = series.iter().flat_map(|(s, _)| s.iter().copied()).max().unwrap_or(0).max(1) as f32;
    p.rect_filled(rect, CornerRadius::same(3), rgba(255, 255, 255, 8));
    for (s, color) in series {
        if s.len() < 2 {
            continue;
        }
        let step = rect.width() / (s.len() - 1) as f32;
        let pts: Vec<egui::Pos2> = s
            .iter()
            .enumerate()
            .map(|(i, v)| pos2(rect.left() + i as f32 * step, rect.bottom() - 1.0 - (rect.height() - 2.0) * (*v as f32 / max)))
            .collect();
        p.add(egui::Shape::line(pts, egui::Stroke::new(1.4_f32, *color)));
    }
}

/// TCP health chips and a traffic graph under a stream's header. Clicking a
/// problem chip filters the packets showing it.
fn stream_health_row(
    ui: &mut egui::Ui,
    sid: usize,
    s: &Stream,
    spark: Option<&(usize, usize, Vec<u64>, Vec<u64>)>,
    filter: &mut Option<String>,
) {
    ui.horizontal_wrapped(|ui| {
        if let Some((id, _, c, sv)) = spark.filter(|sp| sp.0 == sid) {
            let _ = id;
            let (rect, resp) = ui.allocate_exact_size(vec2(180.0, 22.0), Sense::hover());
            sparkline(ui.painter(), rect, &[(c.as_slice(), theme::CLIENT), (sv.as_slice(), theme::SERVER)]);
            let dur = s.duration().max(1e-6);
            resp.on_hover_text(format!(
                "Traffic over the stream's {:.2} s\nclient → server avg {}/s\nserver → client avg {}/s",
                s.duration(),
                human_bytes((s.bytes_client as f64 / dur) as u64),
                human_bytes((s.bytes_server as f64 / dur) as u64)
            ));
        }
        if s.proto != crate::packet::IPPROTO_TCP {
            return;
        }
        let h = &s.health;
        let ms = |v: f64| if v < 0.001 { format!("{:.0} µs", v * 1e6) } else { format!("{:.1} ms", v * 1000.0) };
        if let Some(c) = h.connect_time {
            chip(ui, format!("connect {}", ms(c)), theme::TEXT).on_hover_text("Time from SYN to SYN/ACK as seen by this capture");
        }
        if let Some(avg) = h.rtt_avg() {
            chip(ui, format!("RTT {} (min {} · max {})", ms(avg), ms(h.rtt_min), ms(h.rtt_max)), theme::TEXT)
                .on_hover_text(format!("Data → acknowledgment time, {} samples", h.rtt_samples));
        }
        let mut problem = |ui: &mut egui::Ui, n: u32, text: String, word: &str| {
            if n > 0 && chip(ui, text, theme::WARN).on_hover_text(format!("Click to list these packets ({word})")).clicked() {
                *filter = Some(format!("stream == {sid} && {word}"));
            }
        };
        problem(
            ui,
            h.retransmissions,
            format!("{} retransmissions ({})", h.retransmissions, human_bytes(h.retransmitted_bytes)),
            "retransmission",
        );
        problem(ui, h.out_of_order, format!("{} out of order", h.out_of_order), "out_of_order");
        problem(ui, h.duplicate_acks, format!("{} duplicate ACKs", h.duplicate_acks), "duplicate_ack");
        problem(ui, h.zero_windows, format!("{} zero windows", h.zero_windows), "zero_window");
        problem(ui, h.resets, format!("{} resets", h.resets), "reset");
        if h.missing_bytes > 0 {
            chip(ui, format!("{} not captured", human_bytes(h.missing_bytes)), theme::WARN)
                .on_hover_text("Bytes the capture missed (holes in the reassembled data)");
        }
        if h.problems() == 0 && h.missing_bytes == 0 {
            chip(ui, "no TCP problems", theme::GOOD);
        }
    });
}

fn bar_row(ui: &mut egui::Ui, label: &str, frac: f32, value: &str, color: Color32) -> egui::Response {
    bar_row_keep(ui, label, frac, value, color, 0.0)
}

/// [`bar_row`] keeping `keep_right` points at the right end free of the label
/// (for a sparkline). A label that doesn't fit is cut with "…"; hovering shows all of it.
fn bar_row_keep(ui: &mut egui::Ui, label: &str, frac: f32, value: &str, color: Color32, keep_right: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::click());
    let value = ui.ctx().fonts_mut(|f| f.layout_no_wrap(value.to_string(), FontId::monospace(12.0), theme::WEAK));
    let room = (rect.width() - 16.0 - (value.size().x + 16.0).max(keep_right)).max(20.0);
    let mut job = LayoutJob::single_section(label.to_string(), TextFormat::simple(FontId::proportional(13.0), theme::TEXT));
    job.wrap = egui::text::TextWrapping { max_width: room, max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    let text = ui.ctx().fonts_mut(|f| f.layout_job(job));
    let cut = text.elided;
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(5), rgba(255, 255, 255, 12));
    }
    let bar = Rect::from_min_size(rect.min + vec2(0.0, 3.0), vec2((rect.width() * frac.clamp(0.0, 1.0)).max(2.0), rect.height() - 6.0));
    p.rect_filled(bar, CornerRadius::same(4), with_alpha(color, 70));
    p.galley(rect.left_center() + vec2(8.0, -text.size().y / 2.0), text, theme::TEXT);
    p.galley(rect.right_center() - vec2(8.0 + value.size().x, value.size().y / 2.0), value, theme::WEAK);
    if cut {
        resp.on_hover_text(label)
    } else {
        resp
    }
}

/// Column chart of bytes over time.
fn timeline(ui: &mut egui::Ui, st: &Stats, first_ts: f64) {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 120.0), Sense::hover());
    let p = ui.painter();
    let max = st.timeline.iter().copied().max().unwrap_or(1).max(1);
    let n = st.timeline.len().max(1);
    let base = rect.bottom() - 16.0;
    let bw = rect.width() / n as f32;
    let hovered = resp.hover_pos().map(|pos| (((pos.x - rect.left()) / bw) as usize).min(n - 1));
    for (i, &b) in st.timeline.iter().enumerate() {
        let h = (base - rect.top() - 16.0) * (b as f32 / max as f32);
        let x = rect.left() + i as f32 * bw;
        let bar = Rect::from_min_max(pos2(x + 1.0, base - h), pos2(x + bw - 1.0, base));
        let col = if hovered == Some(i) { theme::ACCENT2 } else { with_alpha(theme::ACCENT, 170) };
        p.rect_filled(bar, CornerRadius::same(2), col);
    }
    p.line_segment([pos2(rect.left(), base), pos2(rect.right(), base)], egui::Stroke::new(1.0_f32, rgba(150, 130, 255, 60)));
    let t0 = st.first_ts - first_ts;
    let t1 = st.last_ts - first_ts;
    let small = FontId::proportional(11.0);
    p.text(rect.left_bottom(), Align2::LEFT_BOTTOM, format!("+{t0:.1}s"), small.clone(), theme::WEAK);
    p.text(rect.right_bottom(), Align2::RIGHT_BOTTOM, format!("+{t1:.1}s"), small.clone(), theme::WEAK);
    let peak = human_bytes((max as f64 / st.bin_secs.max(1e-6)) as u64);
    p.text(rect.left_top(), Align2::LEFT_TOP, format!("peak {peak}/s"), small, theme::WEAK);
    if let Some(i) = hovered {
        let from = t0 + i as f64 * st.bin_secs;
        let rate = human_bytes((st.timeline[i] as f64 / st.bin_secs.max(1e-6)) as u64);
        resp.on_hover_text(format!("+{from:.1}s … +{:.1}s\n{} · {rate}/s", from + st.bin_secs, human_bytes(st.timeline[i])));
    }
}

fn step(ui: &mut egui::Ui, n: &str, title: &str, desc: &str) {
    ui.horizontal(|ui| {
        chip(ui, n, theme::ACCENT2);
        ui.label(RichText::new(title).strong());
        ui.label(RichText::new(desc).color(theme::WEAK));
    });
}

/// 100000 → "100k", 1000000 → "1M".
fn compact_count(n: u64) -> String {
    match n {
        n if n >= 1_000_000 && n % 1_000_000 == 0 => format!("{}M", n / 1_000_000),
        n if n >= 1_000 && n % 1_000 == 0 => format!("{}k", n / 1_000),
        n => n.to_string(),
    }
}

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn format_duration(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 60.0 {
        format!("{s:.1}s")
    } else if s < 3600.0 {
        format!("{}m {:02}s", (s / 60.0) as u64, (s % 60.0) as u64)
    } else {
        format!("{}h {:02}m", (s / 3600.0) as u64, ((s % 3600.0) / 60.0) as u64)
    }
}

/// First interface with a real IPv4 address (skips loopback and unconnected
/// adapters), or simply the first one.
fn default_device(devs: &[DeviceInfo]) -> usize {
    let usable =
        |a: &String| a.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified());
    devs.iter().position(|d| d.addrs.iter().any(usable)).unwrap_or(0)
}

fn mark_visible(visible: &mut Vec<bool>, list: &mut Vec<usize>, sid: usize) {
    if sid >= visible.len() {
        visible.resize(sid + 1, false);
    }
    if !visible[sid] {
        visible[sid] = true;
        if let Err(pos) = list.binary_search(&sid) {
            list.insert(pos, sid);
        }
    }
}

fn mono(ui: &mut egui::Ui, s: &str) {
    mono_marked(ui, s, None);
}

/// Like [`mono`], with the matches of a search highlighted.
fn mono_marked(ui: &mut egui::Ui, s: &str, hl: Option<Highlight>) {
    if s.len() > BIG_TEXT {
        // Big text: draw only the visible lines (a text box would lay out all of it every frame).
        text_lines(ui, s, hl);
        return;
    }
    if let Some(h) = hl {
        text_marked(ui, s, h);
        return;
    }
    let mut text = s;
    ui.add(egui::TextEdit::multiline(&mut text).code_editor().desired_width(f32::INFINITY).desired_rows(1));
}

/// What a view highlights: the Find (Ctrl+F) text while the Find bar is open.
fn find_highlight(find: &Find) -> Option<Highlight<'_>> {
    let pattern = find.pattern.as_ref().filter(|_| find.open)?;
    Some(Highlight { pattern, stamp: text_stamp(&(&find.text, find.mode as u8, find.case_sensitive)) })
}

/// A number that changes when `v` does.
fn text_stamp(v: &impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn show_sections(ui: &mut egui::Ui, sections: &[Section], salt: &str, as_text: &mut bool, hl: Option<Highlight>) {
    if sections.iter().any(|s| s.json.is_some()) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("JSON view").color(theme::WEAK));
            ui.selectable_value(as_text, false, "Tree");
            ui.selectable_value(as_text, true, "Text");
        });
    }
    for (i, s) in sections.iter().enumerate() {
        egui::CollapsingHeader::new(RichText::new(&s.title).strong()).id_salt((salt, i, &s.title)).default_open(true).show(
            ui,
            |ui| match (&s.json, *as_text) {
                (Some(j), false) => {
                    if !s.head.is_empty() {
                        mono_marked(ui, &s.head, hl);
                    }
                    json_tree(ui, egui::Id::unique((salt, "json", i)), j, hl);
                }
                _ => mono_marked(ui, &s.body, hl),
            },
        );
    }
}

fn sections_text(sections: &[Section]) -> String {
    sections.iter().map(|s| format!("=== {} ===\n{}\n", s.title, s.body)).collect::<Vec<_>>().join("\n")
}

fn messages_text(c: &MsgCache) -> String {
    let mut out = String::new();
    for (i, m) in c.list.messages.iter().enumerate() {
        out.push_str(&format!(
            "#{} {} {} bytes{}  {}\n",
            i + 1,
            if m.from_client { "C→S" } else { "S→C" },
            m.len(),
            m.type_id.map(|t| format!(" type={t}")).unwrap_or_default(),
            m.preview
        ));
    }
    out
}

fn layers_text(layers: &[Layer]) -> String {
    let mut s = String::new();
    for l in layers {
        s.push_str(&l.name);
        s.push('\n');
        for (k, v) in &l.fields {
            s.push_str(&format!("    {k}: {v}\n"));
        }
    }
    s
}

fn chunk_header(s: &Stream, c: &Chunk, first_ts: f64) -> String {
    let (from, to) = if c.from_client { (s.client_label(), s.server_label()) } else { (s.server_label(), s.client_label()) };
    format!(
        "── {} {from} → {to} · +{:.6}s · {} ──\n",
        if c.from_client { "client" } else { "server" },
        c.ts - first_ts,
        human_bytes(c.data.len() as u64)
    )
}

/// Bytes as conversation text (runs of binary collapsed when `compact`). A
/// Find match (`mark`: Some(true) for the current one) is drawn so it can't
/// be missed: the current one as dark text on solid orange, others tinted
/// and underlined.
fn append_bytes(job: &mut LayoutJob, data: &[u8], compact: bool, color: Color32, mark: Option<bool>, font: &FontId) {
    let format = |c: Color32| {
        let mut f = TextFormat::simple(font.clone(), c);
        match mark {
            Some(true) => {
                f.background = theme::WARN;
                f.color = theme::BG;
            }
            Some(false) => {
                f.background = with_alpha(theme::WARN, 90);
                f.underline = egui::Stroke::new(1.0, theme::WARN);
            }
            None => {}
        }
        f
    };
    if compact {
        for (binary, text) in decode::text_segments(data, 4) {
            job.append(&text, 0.0, format(if binary { with_alpha(theme::WEAK, 140) } else { color }));
        }
    } else {
        job.append(&decode::text_view(data), 0.0, format(color));
    }
}

/// One row of the Conversation tab. `hits`: Find matches as (chunk, byte
/// range), in order, highlighted (the `current` one stronger).
fn conversation_row(
    s: &Stream,
    row: &convview::Row,
    compact: bool,
    first_ts: f64,
    hits: &[(usize, std::ops::Range<usize>)],
    current: Option<usize>,
    font: &FontId,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let c = &s.chunks[row.chunk];
    let color = if c.from_client { theme::CLIENT } else { theme::SERVER };
    match row.kind {
        convview::Kind::Gap => {
            job.append(&format!("[… {} not captured …]", human_bytes(c.gap_before)), 0.0, TextFormat::simple(font.clone(), theme::WARN));
        }
        convview::Kind::Header => {
            let header = chunk_header(s, c, first_ts);
            job.append(header.trim_end(), 0.0, TextFormat::simple(font.clone(), with_alpha(color, 150)));
        }
        convview::Kind::Text => {
            // Plain text up to each match, then the match on its highlight.
            let mut at = row.range.start;
            for (r, i) in convview::row_hits(row, hits) {
                let r = r.start.max(at)..r.end;
                if r.is_empty() {
                    continue;
                }
                if r.start > at {
                    append_bytes(&mut job, &c.data[at..r.start], compact, color, None, font);
                }
                append_bytes(&mut job, &c.data[r.clone()], compact, color, Some(current == Some(i)), font);
                at = r.end;
            }
            if row.range.end > at {
                append_bytes(&mut job, &c.data[at..row.range.end], compact, color, None, font);
            }
        }
    }
    job
}

fn conversation_text(s: &Stream, hex: bool, first_ts: f64) -> String {
    let mut out = String::new();
    for c in &s.chunks {
        if c.gap_before > 0 {
            out.push_str(&format!("[… {} bytes not captured …]\n", c.gap_before));
        }
        out.push_str(&chunk_header(s, c, first_ts));
        let body = if hex { decode::hexdump(&c.data, usize::MAX) } else { decode::text_view(&c.data) };
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

impl eframe::App for PacketariumApp {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &root.ctx().clone();
        // The window can open behind others (e.g. after the admin prompt), so
        // ask for focus during the first frames, while it becomes visible.
        if self.focus_frames > 0 {
            self.focus_frames -= 1;
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if std::mem::take(&mut self.reset_layout) {
            // Column widths, panel sizes and open sections live in the UI's own memory.
            ctx.data_mut(|d| d.clear());
            ctx.memory_mut(|m| m.reset_areas());
        }
        theme::paint_background(ctx);
        if !matches!(self.driver, DriverSetup::Ready) {
            // Until the capture driver is installed only the setup screen is shown.
            self.poll_driver(ctx);
            titlebar::show(root, self.logo.as_ref(), "", false, &mut self.show_help);
            self.driver_setup(root);
            self.help_window(ctx);
            titlebar::edges(ctx);
            return;
        }
        self.shortcuts(ctx);
        self.poll_capture();
        self.poll_resolver();
        self.poll_bpf_check();
        self.request_bpf_check();
        self.maybe_apply_live_filter(ctx);
        self.poll_keylog();
        if self.capture.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.pending_resolves > 0 || self.bpf_pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        let subtitle = self.subtitle();
        titlebar::show(root, self.logo.as_ref(), &subtitle, self.capture.is_some(), &mut self.show_help);
        self.poll_env_job();
        self.toolbar(root);
        self.status_bar(root);
        match self.tab {
            Tab::Packets => self.packets_view(root),
            Tab::Streams => self.streams_view(root),
            Tab::Overview => self.overview_view(root),
        }
        self.filter_popup(ctx);
        self.help_window(ctx);
        self.color_rules_window(ctx);
        self.crash_notice(ctx);
        self.file_drops(ctx);
        titlebar::edges(ctx);
        let closing = self.close_requested || ctx.input(|i| i.viewport().close_requested());
        self.persist_settings(ctx, closing);
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.024, 0.027, 0.07, 1.0]
    }
}

/// The tab that suits a message best: JSON when it holds some (or a binary
/// encoding that decodes to it), Text when it reads as text, else Strings.
fn message_view(m: &frames::Message, bytes: &[u8]) -> MsgTab {
    if !m.json.is_empty() || m.format.is_some() {
        return MsgTab::Json;
    }
    let body = bytes.get(m.body_start()..).unwrap_or_default();
    let head = &body[..body.len().min(4096)];
    // A multi-byte character cut at the 4 KB mark still counts as text.
    let text = match std::str::from_utf8(head) {
        Ok(t) => Some(t),
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&head[..e.valid_up_to()]).ok(),
        Err(_) => None,
    };
    match text {
        Some(t) if !t.is_empty() && t.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) => MsgTab::Text,
        _ => MsgTab::Strings,
    }
}

/// The icon in front of the status message.
fn status_icon(ui: &mut egui::Ui, kind: StatusKind) {
    if kind == StatusKind::Busy {
        ui.add(egui::Spinner::new().size(14.0));
        return;
    }
    let (rect, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
    let p = ui.painter();
    match kind {
        StatusKind::Live => {
            // A "running" light that slowly pulses.
            let t = ui.input(|i| i.time) as f32;
            let a = 0.55 + 0.45 * (t * 3.0).sin().abs();
            p.circle_filled(rect.center(), 4.5, theme::GOOD.gamma_multiply(a));
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
        StatusKind::Done => icons::paint(p, Icon::Check, rect, theme::GOOD),
        StatusKind::Warn => icons::paint(p, Icon::Warning, rect, theme::WARN),
        StatusKind::Info | StatusKind::Busy => icons::paint(p, Icon::Info, rect, theme::ACCENT2),
    }
}

/// Shows a background job's result (status message or error) once it's done.
fn poll_job(job: &mut Option<Receiver<Result<String, String>>>, status: &mut Status, error: &mut Option<String>) {
    let Some(rx) = job else { return };
    match rx.try_recv() {
        Ok(Ok(msg)) => {
            *status = Status::new(StatusKind::Done, msg);
            *job = None;
        }
        Ok(Err(e)) => {
            *error = Some(e);
            *job = None;
        }
        Err(TryRecvError::Empty) => {}
        Err(TryRecvError::Disconnected) => *job = None,
    }
}

/// Runs `free` on another thread: freeing millions of packets takes long
/// enough to freeze the window.
fn free_later(free: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name("free".into()).spawn(free);
}

/// Frees `items` a few thousand at a time with short pauses. Freeing them all
/// at full speed, even on another thread, slowed the window down, because all
/// threads share the memory allocator.
fn free_gradually<T>(mut items: Vec<T>) {
    const CHUNK: usize = 4096;
    while !items.is_empty() {
        items.truncate(items.len().saturating_sub(CHUNK));
        std::thread::sleep(Duration::from_millis(2));
    }
}
