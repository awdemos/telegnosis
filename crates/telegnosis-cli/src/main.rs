//! telegnosis-cli: the operator-facing command-line application.
//!
//! Safety model:
//! - transmission is OFF by default. The send subcommands refuse unless
//!   `transmission.allow_send = true` is set in the config AND the user runs
//!   the explicit send command.
//! - AI adapters never hold the identity. AI-originated transmission is
//!   disabled by default (`ai.allow_transmission`); operator explicitly
//!   approves every message.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::Deserialize;

use telegnosis_ai::AiAdapter;
use telegnosis_core::sampler::{Grid, SamplerKind};
use telegnosis_core::seed::Seed;
use telegnosis_core::synthesize::synthesize_weights;
use telegnosis_node::{IngestOutcome, Node, PeerRef};
use telegnosis_protocol::crypto::{fingerprint8, Identity};
use telegnosis_protocol::payload::*;
use telegnosis_protocol::{now_ms, validate_received, MessageType};
use telegnosis_transport::{
    loopback_pair, loopback_pair_with_mtu, lossy_pair, LoopbackTransport, LossyConfig,
    LossySimulator, Transport, UdpTransport,
};

macro_rules! tprintln {
    () => {{
        let mut _out = std::io::stdout().lock();
        let _ = std::io::Write::write_all(&mut _out, b"\n");
    }};
    ($($arg:tt)+) => {{
        let mut _out = std::io::stdout().lock();
        let _ = std::io::Write::write_fmt(&mut _out, format_args!("{}\n", format_args!($($arg)+)));
    }};
}

// ---------------- config ----------------

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub transmission: TransmissionCfg,
    #[serde(default)]
    pub transports: HashMap<String, TransportCfg>,
    #[serde(default)]
    pub ai: AiCfg,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TransmissionCfg {
    #[serde(default)]
    pub allow_send: bool,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_minute: u32,
    #[serde(default = "default_max_frame")]
    pub max_frame_size: usize,
    #[serde(default)]
    pub duty_cycle_pct: u32,
    #[serde(default)]
    pub ack_rate_per_minute: Option<u32>,
    #[serde(default)]
    pub ack_burst: Option<u32>,
    #[serde(default)]
    pub inbound_rate_per_minute: Option<u32>,
    #[serde(default)]
    pub inbound_burst: Option<u32>,
    #[serde(default)]
    pub max_attempts: Option<u32>,
}
impl Default for TransmissionCfg {
    fn default() -> Self {
        Self {
            allow_send: false,
            rate_limit_per_minute: default_rate_limit(),
            max_frame_size: default_max_frame(),
            duty_cycle_pct: 0,
            ack_rate_per_minute: None,
            ack_burst: None,
            inbound_rate_per_minute: None,
            inbound_burst: None,
            max_attempts: None,
        }
    }
}
fn default_rate_limit() -> u32 {
    10
}
fn default_max_frame() -> usize {
    256
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TransportCfg {
    pub kind: String,
    #[serde(default)]
    pub local: Option<String>,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub loss_pct: Option<f32>,
    #[serde(default)]
    pub duplicate_pct: Option<f32>,
    #[serde(default)]
    pub corrupt_pct: Option<f32>,
    #[serde(default)]
    pub reorder_pct: Option<f32>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub baud: Option<u32>,
    #[serde(default)]
    pub max_partial_age_ms: Option<u64>,
}
impl Default for TransportCfg {
    fn default() -> Self {
        Self {
            kind: "loopback".into(),
            local: None,
            peer: None,
            mtu: default_mtu(),
            latency_ms: None,
            jitter_ms: None,
            loss_pct: None,
            duplicate_pct: None,
            corrupt_pct: None,
            reorder_pct: None,
            seed: None,
            port: None,
            baud: None,
            max_partial_age_ms: None,
        }
    }
}
fn default_mtu() -> usize {
    256
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct AiCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub allow_transmission: bool,
}

fn dirs_config() -> PathBuf {
    if let Ok(d) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(d);
    }
    dirs_home().join(".config")
}
fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

impl Config {
    pub fn path_default() -> PathBuf {
        if let Ok(p) = std::env::var("TELEGNOSIS_LINK_CONFIG") {
            return PathBuf::from(p);
        }
        let local = PathBuf::from("telegnosis-link.config.json");
        if local.exists() {
            return local;
        }
        dirs_config().join("telegnosis-link").join("config.json")
    }

    pub fn load(explicit: Option<&str>) -> Result<Self> {
        let path = match explicit {
            Some(p) => PathBuf::from(p),
            None => Self::path_default(),
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("config not found at {}", path.display()))?;
        let cfg: Config = serde_json::from_str(&text)
            .with_context(|| format!("config parse error at {}", path.display()))?;
        Ok(cfg)
    }

    pub fn validated(&self) -> std::result::Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.version != 1 {
            errs.push(format!("version must be 1, got {}", self.version));
        }
        if self.transmission.allow_send && self.transmission.rate_limit_per_minute == 0 {
            errs.push("transmission.rate_limit_per_minute must be > 0".into());
        }
        if !(256..=4096).contains(&self.transmission.max_frame_size) {
            errs.push("transmission.max_frame_size must be 256..=4096".into());
        }
        if self.transmission.duty_cycle_pct > 100 {
            errs.push("transmission.duty_cycle_pct must be 0..=100".into());
        }
        if self
            .transmission
            .ack_rate_per_minute
            .is_some_and(|v| v > 1_000_000)
        {
            errs.push("transmission.ack_rate_per_minute must be <= 1000000 when set".into());
        }
        if self.transmission.ack_burst.is_some_and(|v| v > 100_000) {
            errs.push("transmission.ack_burst must be <= 100000 when set".into());
        }
        if self
            .transmission
            .max_attempts
            .is_some_and(|v| !(1..=1_000).contains(&v))
        {
            errs.push("transmission.max_attempts must be in 1..=1000 when set".into());
        }
        if self
            .ai
            .timeout_ms
            .is_some_and(|v| !(10..=120_000).contains(&v))
        {
            errs.push("ai.timeout_ms must be in 10..=120000 when set".into());
        }
        if self.ai.args.len() > 64 || self.ai.args.iter().any(|a| a.len() > 4_096) {
            errs.push("ai.args must have at most 64 entries of <=4096 bytes each".into());
        }
        if let Some(d) = &self.dir {
            if d.trim().is_empty() {
                errs.push("dir must not be empty".into());
            }
        }
        for (name, t) in &self.transports {
            if !(256..=65_507).contains(&t.mtu) {
                errs.push(format!(
                    "transport {name}: mtu must be 256..=65507, got {}",
                    t.mtu
                ));
            }
            match t.kind.as_str() {
                "loopback" => {}
                "lossy" => {
                    for (field, p) in [
                        ("loss_pct", t.loss_pct),
                        ("duplicate_pct", t.duplicate_pct),
                        ("corrupt_pct", t.corrupt_pct),
                        ("reorder_pct", t.reorder_pct),
                    ] {
                        if let Some(v) = p {
                            if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                                errs.push(format!(
                                    "transport {name}: {field} must be a finite value in 0.0..=1.0, got {v}"
                                ));
                            }
                        }
                    }
                    if let Some(ms) = t.latency_ms {
                        if ms > 60_000 {
                            errs.push(format!(
                                "transport {name}: latency_ms must be <= 60000, got {ms}"
                            ));
                        }
                    }
                    if let Some(ms) = t.jitter_ms {
                        if ms > 60_000 {
                            errs.push(format!(
                                "transport {name}: jitter_ms must be <= 60000, got {ms}"
                            ));
                        }
                    }
                }
                "udp" => match (t.local.as_deref(), t.peer.as_deref()) {
                    (Some(l), Some(p)) => {
                        match l.parse::<std::net::SocketAddr>() {
                            Ok(addr) if addr.port() == 0 => errs.push(format!(
                                "transport {name}: local port must not be 0 for CLI listen"
                            )),
                            Err(_) => {
                                errs.push(format!("transport {name}: invalid local addr '{l}'"))
                            }
                            _ => {}
                        }
                        let lp = l.parse::<std::net::SocketAddr>().ok();
                        match p.parse::<std::net::SocketAddr>() {
                            Ok(addr) if addr.port() == 0 => {
                                errs.push(format!("transport {name}: peer port must not be 0"))
                            }
                            Ok(addr)
                                if lp.map(|la| la.is_ipv4() != addr.is_ipv4()).unwrap_or(false) =>
                            {
                                errs.push(format!(
                                    "transport {name}: local '{l}' and peer '{p}' must use the same IP address family"
                                ))
                            }
                            Err(_) => {
                                errs.push(format!("transport {name}: invalid peer addr '{p}'"))
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        if t.local.is_none() {
                            errs.push(format!("transport {name}: missing local addr"));
                        }
                        if t.peer.is_none() {
                            errs.push(format!("transport {name}: missing peer addr"));
                        }
                    }
                },
                "serial" => {
                    if t.port.as_deref().map(str::trim).unwrap_or("").is_empty() {
                        errs.push(format!("transport {name}: missing or empty port"));
                    }
                    if let Some(baud) = t.baud {
                        if baud == 0 || baud > 4_000_000 {
                            errs.push(format!("transport {name}: baud must be 1..=4000000"));
                        }
                    }
                    if t.max_partial_age_ms
                        .is_some_and(|ms| !(1_000..=300_000).contains(&ms))
                    {
                        errs.push(format!(
                            "transport {name}: max_partial_age_ms must be in 1000..=300000 when set"
                        ));
                    }
                }
                other => errs.push(format!("transport {name}: unknown kind '{other}'")),
            }
        }
        if self.ai.enabled
            && self
                .ai
                .program
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            errs.push("ai.program must be set and non-empty when ai.enabled is true".into());
        } else if let Some(p) = &self.ai.program {
            if p.trim().is_empty() {
                errs.push("ai.program must not be empty when provided".into());
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

// ---------------- CLI definition ----------------

#[derive(Parser, Clone, Debug)]
#[command(
    name = "telegnosis",
    version,
    about = "Telegnosis Link — offline, delay-tolerant compact messaging"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<String>,
    #[arg(long, global = true)]
    dir: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    Init,
    Pubkey,
    KeysGenerate,
    ConfigValidate {
        #[arg(conflicts_with = "config")]
        path: Option<String>,
    },
    SeedGenerate,
    SeedInspect {
        #[arg(allow_hyphen_values = true)]
        seed: String,
    },
    SeedSynthesize {
        #[arg(allow_hyphen_values = true)]
        seed: String,
        /// Sampler kind: cartesian-grid, rule-of-thirds (count fixed at 9), vogel-spiral, harmonic-tripod (points = 3*count)
        #[arg(long, default_value = "rule-of-thirds")]
        sampler: String,
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
    SendText {
        #[arg(long)]
        to: String,
        #[arg(long)]
        transport: Option<String>,
        #[arg(required = true)]
        message: Vec<String>,
    },
    SendSeed {
        #[arg(long)]
        to: String,
        #[arg(long)]
        transport: Option<String>,
        #[arg(allow_hyphen_values = true)]
        seed: String,
        #[arg(long, default_value = "rule-of-thirds")]
        sampler: String,
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
    Listen {
        #[arg(long)]
        transport: Option<String>,
        #[arg(long)]
        once: bool,
    },
    PeersList,
    MessagesList,
    MessagesShow {
        id: String,
    },
    Seed {
        #[command(subcommand)]
        command: SeedSubcommands,
    },
    Peers {
        #[command(subcommand)]
        command: PeersSubcommands,
    },
    Messages {
        #[command(subcommand)]
        command: MessagesSubcommands,
    },
    OutboxList,
    Outbox {
        #[command(subcommand)]
        command: OutboxSubcommands,
    },
    SelfTest,
    SimulateDemo,
}

#[derive(Subcommand, Debug, Clone)]
enum SeedSubcommands {
    Generate,
    Inspect {
        #[arg(allow_hyphen_values = true)]
        seed: String,
    },
    Synthesize {
        #[arg(allow_hyphen_values = true)]
        seed: String,
        #[arg(long, default_value = "rule-of-thirds")]
        sampler: String,
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum PeersSubcommands {
    List,
}

#[derive(Subcommand, Debug, Clone)]
enum OutboxSubcommands {
    List,
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum MessagesSubcommands {
    List,
    Show { id: String },
}

// ---------------- helpers ----------------

fn node_dir_from_config(cfg: &Config, cli_override: Option<&str>) -> PathBuf {
    if let Some(d) = cli_override {
        return PathBuf::from(d);
    }
    if let Some(d) = &cfg.dir {
        return PathBuf::from(d);
    }
    PathBuf::from("telegnosis-node")
}

fn load_node(cfg: &Config, cli_override: Option<&str>) -> Result<Node> {
    let dir = node_dir_from_config(cfg, cli_override);
    if std::fs::symlink_metadata(Path::new(&dir).join("identity.secret")).is_err() {
        bail!(
            "no identity at {} — run `telegnosis init` first",
            dir.display()
        );
    }
    Ok(Node::open(&dir)?)
}

fn default_config() -> Config {
    Config {
        version: 1,
        dir: None,
        transmission: TransmissionCfg::default(),
        transports: HashMap::new(),
        ai: AiCfg::default(),
    }
}

fn display_time(ms: u64) -> String {
    let secs = ms / 1000;
    // Manual UTC rendering to avoid pulling chrono/zip.
    let days = secs / 86400;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        year, month, day, h, m, s
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm (civil calendar from days since epoch)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

// ---------------- commands ----------------

fn load_config_or_default(cli: &Cli) -> Result<Config> {
    let explicit_env = std::env::var_os("TELEGNOSIS_LINK_CONFIG").is_some();
    let explicit_flag = cli.config.is_some();
    let default_file_exists =
        Path::new("telegnosis-link.config.json").exists() || Config::path_default().exists();
    if !explicit_env && !explicit_flag && !default_file_exists {
        return Ok(default_config());
    }
    let cfg = Config::load(cli.config.as_deref())?;
    validate_cfg_or_bail(&cfg)?;
    Ok(cfg)
}

fn cmd_init(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let dir = node_dir_from_config(&cfg, cli.dir.as_deref());
    let node = Node::create(&dir)?;
    tprintln!("node created at {}", dir.display());
    tprintln!("  public key:  {}", hex::encode(node.identity().public));
    tprintln!("  fingerprint: {}", node.fingerprint_hex());
    tprintln!();
    if let Some(d) = cli.dir.as_deref() {
        tprintln!("Next: run `telegnosis --dir {d} peers list` to see known peers.");
    } else {
        tprintln!(
            "Next: run `telegnosis peers list` to see known peers, `telegnosis listen --transport loopback` to watch."
        );
    }
    Ok(())
}

fn cmd_pubkey(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let node = load_node(&cfg, cli.dir.as_deref())?;
    tprintln!("public key:  {}", hex::encode(node.identity().public));
    tprintln!("fingerprint: {}", node.fingerprint_hex());
    Ok(())
}

fn cmd_keys_generate(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let dir = node_dir_from_config(&cfg, cli.dir.as_deref());
    if Path::new(&dir).join("identity.secret").exists() {
        bail!(
            "identity already exists at {} — refusing to overwrite (rm it manually to rotate)",
            dir.display()
        );
    }
    let node = Node::create(&dir)?;
    tprintln!("identity generated at {}", dir.display());
    tprintln!("  public key:  {}", hex::encode(node.identity().public));
    tprintln!("  fingerprint: {}", node.fingerprint_hex());
    tprintln!();
    tprintln!(
        "WARNING: identity.secret is the only copy of this key. Back it up and keep it private."
    );
    Ok(())
}

fn cmd_config_validate(cli: &Cli) -> Result<()> {
    let cfg = Config::load(cli.config.as_deref()).context("config load failed")?;
    match cfg.validated() {
        Ok(()) => {
            tprintln!(
                "OK — valid config (version {}, {} transport(s), send={})",
                cfg.version,
                cfg.transports.len(),
                cfg.transmission.allow_send
            );
            if !cfg.transmission.allow_send {
                tprintln!("NOTE: transmission disabled (transmission.allow_send=false). `telegnosis send-text`/`send-seed` will refuse.");
            }
            Ok(())
        }
        Err(errs) => {
            for e in &errs {
                tprintln!("  ERROR: {e}");
            }
            bail!("config invalid — {} error(s)", errs.len());
        }
    }
}

fn parse_seed_arg(s: &str) -> Result<Seed> {
    let s = s.trim();
    if s.len() == 48 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes = hex::decode(s)?;
        let mut arr = [0u8; 24];
        arr.copy_from_slice(&bytes);
        return Ok(Seed::from_bytes(arr)?);
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
        if let Some(cx) = v.get("cx").and_then(|x| x.as_f64()) {
            let cy = v
                .get("cy")
                .and_then(|x| x.as_f64())
                .context("missing numeric cy")?;
            let level = v
                .get("level")
                .and_then(|x| x.as_f64())
                .context("missing numeric level")?;
            return Ok(Seed::new(cx, cy, level)?);
        }
    }
    Ok(Seed::from_compact_string(s)?)
}

fn cmd_seed_generate() -> Result<()> {
    let cx = rand::random::<f64>() * 0.9 - 0.45;
    let cy = rand::random::<f64>() * 0.2 - 0.1;
    let level = 0.2 + rand::random::<f64>() * 1.8;
    let s = Seed::new(cx, cy, level)?;
    tprintln!("seed:    {}", s.to_exact_string());
    tprintln!("bytes:   {}", hex::encode(s.to_bytes()));
    tprintln!("cx:      {}", s.cx);
    tprintln!("cy:      {}", s.cy);
    tprintln!("level:   {}", s.level);
    Ok(())
}

fn cmd_seed_inspect(seed_str: &str) -> Result<()> {
    let seed = parse_seed_arg(seed_str)?;
    tprintln!("cx:      {:.9}", seed.cx);
    tprintln!("cy:      {:.9}", seed.cy);
    tprintln!("level:   {:.9}", seed.level);
    tprintln!("bytes:   {}", hex::encode(seed.to_bytes()));
    tprintln!("compact: {}", seed.to_compact_string());
    Ok(())
}

fn validate_count_for_kind(kind: SamplerKind, count: usize) -> Result<u32> {
    use telegnosis_core::sampler::{MAX_GRID_SIDE, MAX_LINEAR_COUNT};
    let max = match kind {
        SamplerKind::CartesianGrid => MAX_GRID_SIDE,
        SamplerKind::HarmonicTripod => MAX_LINEAR_COUNT / 3,
        _ => MAX_LINEAR_COUNT,
    };
    if count == 0 || count > max {
        bail!("count for {} must be 1..={max}, got {count}", kind.as_str());
    }
    u32::try_from(count).context("count exceeds u32::MAX")
}

fn validate_cfg_or_bail(cfg: &Config) -> Result<()> {
    cfg.validated()
        .map_err(|errs| anyhow::anyhow!("config invalid: {}", errs.join("; ")))
}

fn cmd_seed_synthesize(seed_str: &str, sampler_str: &str, count: usize) -> Result<()> {
    let seed = parse_seed_arg(seed_str)?;
    let kind = SamplerKind::from_str_opt(sampler_str)
        .ok_or_else(|| anyhow::anyhow!("unknown sampler '{sampler_str}' (expected cartesian-grid, rule-of-thirds, vogel-spiral, harmonic-tripod)"))?;
    validate_count_for_kind(kind, count)?;
    let g = Grid::new(kind, count);
    let stats = synthesize_weights(&seed, &g);
    let max_w = stats.weights.iter().cloned().fold(0.0f64, f64::max);
    tprintln!("seed:     {}", seed.to_exact_string());
    tprintln!("sampler:  {} (count={})", kind.as_str(), stats.count);
    tprintln!("max weight: {:.4}", max_w);
    tprintln!(
        "quantized: {} bytes ({} sample points)",
        stats.quantized.len(),
        stats.count
    );
    tprintln!(
        "digest:   {:016x} (fnv1a_64, 64-bit; not cryptographic)",
        stats.digest
    );
    Ok(())
}

/// The single place send commands check transmission gating.
fn require_transmission(cfg: &Config) -> Result<()> {
    if !cfg.transmission.allow_send {
        bail!(
            "transmission disabled in config (transmission.allow_send=false). Set it true to send."
        );
    }
    Ok(())
}

async fn open_transport(cfg: &Config, which: &str) -> Result<TransportKind> {
    open_transport_inner(cfg, which, false).await
}

async fn open_send_transport(cfg: &Config, which: &str) -> Result<TransportKind> {
    open_transport_inner(cfg, which, true).await
}

fn resolve_transport_name(cfg: &Config, requested: Option<&str>) -> Result<String> {
    if let Some(r) = requested {
        return Ok(r.to_string());
    }
    if cfg.transports.contains_key("loopback") || cfg.transports.is_empty() {
        return Ok("loopback".to_string());
    }
    if cfg.transports.len() == 1 {
        if let Some(k) = cfg.transports.keys().next() {
            return Ok(k.clone());
        }
    }
    let mut keys: Vec<&String> = cfg.transports.keys().collect();
    keys.sort();
    let list = keys
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "multiple transports configured ({list}) without a default \"loopback\" key; pass --transport <name> to select one (or explicit --transport loopback for in-process loopback)"
    )
}

async fn open_transport_inner(
    cfg: &Config,
    which: &str,
    ephemeral_udp_local: bool,
) -> Result<TransportKind> {
    let implicit_loopback;
    let t = match cfg.transports.get(which) {
        Some(t) => t,
        None if which == "loopback" => {
            implicit_loopback = TransportCfg::default();
            &implicit_loopback
        }
        None => {
            bail!(
                "transport '{which}' not found in config (known: {})",
                cfg.transports
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    };
    if !(256..=65_507).contains(&t.mtu) {
        bail!(
            "transport '{which}' mtu must be 256..=65507, got {} (min 256 fits envelopes, ACKs, and fragmentation)",
            t.mtu
        );
    }
    match t.kind.as_str() {
        "loopback" => {
            // Keep the peer half alive for the lifetime of the transport so sends
            // are not rejected as Closed. Loopback is still in-process only.
            let (a, b) = loopback_pair_with_mtu("cli-local", "cli-peer", t.mtu);
            Ok(TransportKind::Loopback {
                local: a,
                _peer: Box::new(b),
            })
        }
        "lossy" => {
            // Explicit config values only: unspecified impairments default to 0 (no surprise
            // corruption/reorder inherited from `mild()` when setting just `loss_pct`).
            let config = LossyConfig {
                latency_ms: t.latency_ms.unwrap_or(0),
                jitter_ms: t.jitter_ms.unwrap_or(0),
                loss_pct: t.loss_pct.unwrap_or(0.0),
                duplicate_pct: t.duplicate_pct.unwrap_or(0.0),
                corrupt_pct: t.corrupt_pct.unwrap_or(0.0),
                reorder_pct: t.reorder_pct.unwrap_or(0.0),
                mtu: t.mtu,
                seed: t.seed.unwrap_or(0xF1C7E41),
            };
            let (a, b) = lossy_pair("cli-local", "cli-peer", config);
            Ok(TransportKind::Lossy {
                local: a,
                _peer: Box::new(b),
            })
        }
        "udp" => {
            let local: std::net::SocketAddr =
                t.local.as_deref().context("missing local addr")?.parse()?;
            let local_bind = if ephemeral_udp_local {
                std::net::SocketAddr::new(local.ip(), 0)
            } else {
                local
            };
            let peer: std::net::SocketAddr =
                t.peer.as_deref().context("missing peer addr")?.parse()?;
            let tr = UdpTransport::bind("cli-udp", local_bind, peer, t.mtu).await?;
            Ok(TransportKind::Udp(tr))
        }
        "serial" => {
            #[cfg(feature = "serial")]
            {
                let port = t.port.as_deref().context("missing serial port")?;
                let baud = t.baud.unwrap_or(9600);
                if baud == 0 {
                    bail!("serial baud must be > 0");
                }
                let sp = telegnosis_transport::serial::real::SerialPort::open(port, baud)
                    .map_err(|e| anyhow::anyhow!("opening serial port {port}: {e}"))?;
                let tr = telegnosis_transport::SerialTransport::new(sp, "cli-serial", t.mtu);
                let tr = match t.max_partial_age_ms {
                    Some(ms) => tr.with_max_partial_age(std::time::Duration::from_millis(ms)),
                    None => tr,
                };
                Ok(TransportKind::Serial(tr))
            }
            #[cfg(not(feature = "serial"))]
            {
                bail!(
                    "serial transport requires rebuilding with --features serial (cargo build -p telegnosis-cli --features serial); see docs/hardware.md"
                );
            }
        }
        other => bail!("unknown transport kind: {other}"),
    }
}

#[allow(clippy::large_enum_variant)]
/// Transport arms; boxing a held peer end keeps loopback/lossy pairs alive.
enum TransportKind {
    Loopback {
        local: LoopbackTransport,
        _peer: Box<LoopbackTransport>,
    },
    Lossy {
        local: LossySimulator,
        _peer: Box<LossySimulator>,
    },
    Udp(UdpTransport),
    #[cfg(feature = "serial")]
    Serial(telegnosis_transport::SerialTransport<telegnosis_transport::serial::real::SerialPort>),
}

impl Transport for TransportKind {
    fn info(&self) -> telegnosis_transport::TransportInfo {
        match self {
            Self::Loopback { local: t, .. } => t.info(),
            Self::Lossy { local: t, .. } => t.info(),
            Self::Udp(t) => t.info(),
            #[cfg(feature = "serial")]
            Self::Serial(t) => t.info(),
        }
    }
    fn status(&self) -> telegnosis_transport::LinkStatus {
        match self {
            Self::Loopback { local: t, .. } => t.status(),
            Self::Lossy { local: t, .. } => t.status(),
            Self::Udp(t) => t.status(),
            #[cfg(feature = "serial")]
            Self::Serial(t) => t.status(),
        }
    }
    async fn mtu(&self) -> usize {
        match self {
            Self::Loopback { local: t, .. } => t.mtu().await,
            Self::Lossy { local: t, .. } => t.mtu().await,
            Self::Udp(t) => t.mtu().await,
            #[cfg(feature = "serial")]
            Self::Serial(t) => t.mtu().await,
        }
    }
    async fn send(&mut self, frame: &[u8]) -> Result<(), telegnosis_transport::TransportError> {
        match self {
            Self::Loopback { local: t, .. } => t.send(frame).await,
            Self::Lossy { local: t, .. } => t.send(frame).await,
            Self::Udp(t) => t.send(frame).await,
            #[cfg(feature = "serial")]
            Self::Serial(t) => t.send(frame).await,
        }
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, telegnosis_transport::TransportError> {
        match self {
            Self::Loopback { local: t, .. } => t.recv().await,
            Self::Lossy { local: t, .. } => t.recv().await,
            Self::Udp(t) => t.recv().await,
            #[cfg(feature = "serial")]
            Self::Serial(t) => t.recv().await,
        }
    }
}

async fn cmd_send_text(
    cli: &Cli,
    to: &str,
    transport_arg: Option<&str>,
    msg: &[String],
) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    validate_cfg_or_bail(&cfg)?;
    require_transmission(&cfg)?;
    let transport_name = resolve_transport_name(&cfg, transport_arg)?;
    let transport_name = transport_name.as_str();
    let text = msg.join(" ");
    let mut t = open_send_transport(&cfg, transport_name).await?;
    let mut node = load_node(&cfg, cli.dir.as_deref())?;
    node.rate_limit_per_minute = cfg.transmission.rate_limit_per_minute;
    node.max_frame_size = cfg.transmission.max_frame_size;
    if let Some(m) = cfg.transmission.max_attempts {
        node.max_attempts = m;
    }
    node.transport_label = transport_name.to_string();
    let dest_ref =
        PeerRef::from_str(to).map_err(|e| anyhow::anyhow!("invalid peer '{to}': {e}"))?;
    let result = node.send_text(&mut t, &dest_ref, &text).await?;
    tprintln!(
        "transport: {}",
        render_transport_label(&cfg, transport_name)
    );
    tprintln!("msg_id:    {}", result.msg_id_hex);
    tprintln!("session:   {}", result.session_id_hex);
    tprintln!("copies:    {}", result.sent_copies);
    if let Some(err) = result.error {
        tprintln!("queued for retry: {err}");
    }
    Ok(())
}

async fn cmd_send_seed(
    cli: &Cli,
    to: &str,
    transport_arg: Option<&str>,
    seed_str: &str,
    sampler_str: &str,
    count: usize,
) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    validate_cfg_or_bail(&cfg)?;
    let resolved_transport = resolve_transport_name(&cfg, transport_arg)?;
    let transport_name = resolved_transport.as_str();
    require_transmission(&cfg)?;
    let seed = parse_seed_arg(seed_str)?;
    let kind = SamplerKind::from_str_opt(sampler_str)
        .ok_or_else(|| anyhow::anyhow!("unknown sampler '{sampler_str}'"))?;
    let count_u32 = validate_count_for_kind(kind, count)?;
    let mut t = open_send_transport(&cfg, transport_name).await?;
    let mut node = load_node(&cfg, cli.dir.as_deref())?;
    node.rate_limit_per_minute = cfg.transmission.rate_limit_per_minute;
    node.max_frame_size = cfg.transmission.max_frame_size;
    if let Some(m) = cfg.transmission.max_attempts {
        node.max_attempts = m;
    }
    node.transport_label = transport_name.to_string();
    let dest_ref =
        PeerRef::from_str(to).map_err(|e| anyhow::anyhow!("invalid peer '{to}': {e}"))?;
    let result = node
        .send_seed(&mut t, &dest_ref, &seed, kind, count_u32)
        .await?;
    tprintln!(
        "transport: {}",
        render_transport_label(&cfg, transport_name)
    );
    tprintln!("seed:      {}", seed.to_exact_string());
    tprintln!("msg_id:    {}", result.msg_id_hex);
    tprintln!("session:   {}", result.session_id_hex);
    tprintln!("copies:    {}", result.sent_copies);
    if let Some(err) = result.error {
        tprintln!("queued for retry: {err}");
    }
    Ok(())
}

async fn cmd_listen(cli: &Cli, transport_arg: Option<&str>, once: bool) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    validate_cfg_or_bail(&cfg)?;
    let transport_name = resolve_transport_name(&cfg, transport_arg)?;
    let transport_name = transport_name.as_str();
    let mut t = open_transport(&cfg, transport_name).await?;
    let mut node = load_node(&cfg, cli.dir.as_deref())?;
    node.transport_label = transport_name.to_string();
    node.ack_rate_per_minute = cfg
        .transmission
        .ack_rate_per_minute
        .unwrap_or_else(|| 90u32.max(cfg.transmission.rate_limit_per_minute.saturating_mul(2)));
    node.ack_burst = cfg
        .transmission
        .ack_burst
        .unwrap_or_else(|| 4u32.max(cfg.transmission.rate_limit_per_minute / 6).max(8));
    if let Some(v) = cfg.transmission.inbound_rate_per_minute {
        node.inbound_rate_per_minute = v;
    }
    if let Some(v) = cfg.transmission.inbound_burst {
        node.inbound_burst = v;
    }

    // AI adapter (disabled by default).
    let ai_cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut ai: Option<telegnosis_ai::StdioAiAdapter> = None;
    if cfg.ai.enabled {
        if let Some(program) = &cfg.ai.program {
            let mut adapter = telegnosis_ai::StdioAiAdapter::new(program, cfg.ai.args.clone())
                .with_cancel_flag(ai_cancel_flag.clone());
            if let Some(ms) = cfg.ai.timeout_ms {
                adapter = adapter.with_timeout(std::time::Duration::from_millis(ms));
            }
            ai = Some(adapter);
            tprintln!("AI: enabled ({})", program);
        } else {
            tprintln!("AI: enabled but no program set — ignoring");
        }
    }

    tprintln!(
        "listening on '{}' (ctrl-c to quit)",
        render_transport_label(&cfg, transport_name)
    );
    tprintln!(
        "state dir: {}",
        node_dir_from_config(&cfg, cli.dir.as_deref()).display()
    );
    let mut err_backoff_ms: u64 = 50;
    let mut last_retry = tokio::time::Instant::now();
    let mut link_closed_exit = false;
    let mut rejected_count: u64 = 0;
    let mut last_reject_log: Option<std::time::Instant> = None;
    type AiWorkerMsg = (
        telegnosis_ai::StdioAiAdapter,
        Result<telegnosis_ai::AiDecision, telegnosis_ai::AiError>,
    );
    let mut ai_rx: Option<tokio::sync::oneshot::Receiver<AiWorkerMsg>> = None;
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        // Check retry timer on every loop pass so inbound floods cannot starve outbox retries.
        if cfg.transmission.allow_send
            && last_retry.elapsed() >= std::time::Duration::from_millis(500)
        {
            tokio::select! {
                biased;
                _ = &mut ctrl_c => {
                    tprintln!("(interrupt received, shutting down cleanly)");
                    break;
                }
                r = node.retry_outbox(&mut t) => {
                    if let Err(e) = r {
                        tprintln!("(outbox retry error: {e})");
                    }
                    last_retry = tokio::time::Instant::now();
                }
            }
        }

        let recv_res = tokio::select! {
            _ = &mut ctrl_c => {
                tprintln!("(interrupt received, shutting down cleanly)");
                break;
            }
            r = tokio::time::timeout(std::time::Duration::from_secs(1), t.recv()) => r.ok(),
            res = async {
                match ai_rx.as_mut() {
                    Some(rx) => rx.await.ok(),
                    None => std::future::pending::<Option<AiWorkerMsg>>().await,
                }
            } => {
                if let Some((adapter, result)) = res {
                    ai = Some(adapter);
                    print_ai_decision(result);
                }
                ai_rx = None;
                continue;
            }
        };
        let Some(recv_res) = recv_res else {
            continue;
        };
        let frame = match recv_res {
            Ok(Some(f)) => {
                err_backoff_ms = 50;
                f
            }
            Ok(None) => {
                tprintln!("(link closed)");
                link_closed_exit = true;
                break;
            }
            Err(telegnosis_transport::TransportError::Closed) => {
                tprintln!("(link closed)");
                link_closed_exit = true;
                break;
            }
            Err(e) => {
                tprintln!("(recv error: {e})");
                if once {
                    return Err(anyhow::anyhow!("receive failed: {e}"));
                }
                tokio::time::sleep(std::time::Duration::from_millis(err_backoff_ms)).await;
                err_backoff_ms = (err_backoff_ms * 2).min(5_000);
                continue;
            }
        };
        // validate + persist (fragments buffered until reassembled; duplicates re-ACKed within budget)
        let (complete, is_new) = match node.ingest_inbound(&frame) {
            Ok(IngestOutcome::Delivered(w)) => (w, true),
            Ok(IngestOutcome::Duplicate(w)) => (w, false),
            Ok(IngestOutcome::BufferedFragment) => continue,
            Err(e) => {
                rejected_count += 1;
                let now = std::time::Instant::now();
                let due_log = last_reject_log
                    .map(|t| now.duration_since(t) >= std::time::Duration::from_millis(500))
                    .unwrap_or(true);
                if due_log {
                    tprintln!("(rejected {rejected_count} frame(s), last: {e})");
                    rejected_count = 0;
                    last_reject_log = Some(now);
                }
                continue;
            }
        };
        if is_new {
            if let Err(e) = print_message(&complete) {
                tprintln!("(display error: {e})");
            }
        }
        // Rate/cooldown-gated ACKs. Duplicates re-ACK within budget and never end `--once`.
        let acked = maybe_send_ack(&cfg, &mut node, &mut t, &complete, !is_new).await;
        if !is_new {
            if acked {
                tprintln!("(retransmission re-ACKed)");
            }
            continue;
        }
        if once {
            if let Some(mut adapter) = ai.take() {
                if let Some(inbound) = build_ai_inbound(&complete) {
                    let (tx, mut rx) = tokio::sync::oneshot::channel::<AiWorkerMsg>();
                    std::thread::spawn(move || {
                        let res = adapter.on_message(&inbound);
                        let _ = tx.send((adapter, res));
                    });
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => {
                            tprintln!("(interrupt received, shutting down cleanly)");
                            ai_cancel_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), &mut rx).await;
                        }
                        res = &mut rx => {
                            if let Ok((_adapter, result)) = res {
                                print_ai_decision(result);
                            }
                        }
                    }
                }
            }
            break;
        }
        // AI decision (no auto-transmission; drafts only). Runs on a dedicated worker thread
        // so a slow adapter never blocks recv, ACKs, outbox retries, or SIGINT shutdown.
        // At most one AI call is in flight at a time; messages arriving while busy skip AI.
        if ai_rx.is_none() {
            if let Some(mut adapter) = ai.take() {
                if let Some(inbound) = build_ai_inbound(&complete) {
                    let (tx, rx) = tokio::sync::oneshot::channel::<AiWorkerMsg>();
                    std::thread::spawn(move || {
                        let res = adapter.on_message(&inbound);
                        let _ = tx.send((adapter, res));
                    });
                    ai_rx = Some(rx);
                }
            }
        }
    }
    if ai_rx.is_some() {
        ai_cancel_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(mut rx) = ai_rx.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), &mut rx).await;
        }
    }
    if let Err(e) = node.release_owned_claims() {
        tprintln!("(claim release error on exit: {e})");
    }
    if link_closed_exit {
        return Err(anyhow::anyhow!("link closed"));
    }
    Ok(())
}
fn build_ai_inbound(wire: &[u8]) -> Option<telegnosis_ai::AiInbound> {
    let (header, payload) = validate_received(wire, now_ms(), None).ok()?;
    Some(telegnosis_ai::AiInbound {
        msg_id_hex: hex::encode(header.msg_id),
        msg_type: header.msg_type.to_u8(),
        sender_fingerprint_hex: hex::encode(fingerprint8(&header.sender)),
        text: match header.msg_type {
            MessageType::Text => parse_text(&payload).ok(),
            MessageType::AiRequest | MessageType::AiResponse => parse_ai_payload(&payload).ok(),
            _ => None,
        },
        seed: if header.msg_type == MessageType::SeedAnnouncement {
            parse_seed_announcement(&payload).ok().map(|ann| ann.seed)
        } else {
            None
        },
        seed_sampler: if header.msg_type == MessageType::SeedAnnouncement {
            parse_seed_announcement(&payload).ok().map(|a| a.sampler)
        } else {
            None
        },
        readout_available: header.msg_type == MessageType::Readout,
    })
}

fn print_ai_decision(result: Result<telegnosis_ai::AiDecision, telegnosis_ai::AiError>) {
    match result {
        Ok(decision) => match decision.kind {
            telegnosis_ai::AiDecisionKind::ReplyDraft => {
                tprintln!(
                    "AI (draft - NOT sent): {}",
                    sanitize_terminal(&decision.text.unwrap_or_default())
                );
            }
            telegnosis_ai::AiDecisionKind::ReconstructSeed => {
                tprintln!("AI: wants to reconstruct the seed (seed announcement observed)");
            }
            telegnosis_ai::AiDecisionKind::Escalate => {
                tprintln!("AI: escalation requested")
            }
            telegnosis_ai::AiDecisionKind::Ignore => {}
            telegnosis_ai::AiDecisionKind::AnnounceSeed => {
                tprintln!("AI: asked to announce seed (transmission disabled by default)");
            }
        },
        Err(e) => tprintln!("AI error: {e}"),
    }
}

async fn maybe_send_ack(
    cfg: &Config,
    node: &mut Node,
    t: &mut TransportKind,
    wire: &[u8],
    is_reack: bool,
) -> bool {
    if !cfg.transmission.allow_send {
        return false;
    }
    if let Ok(env) = telegnosis_protocol::decode_envelope(wire) {
        if env.header.msg_type != MessageType::Ack
            && env.header.flags & telegnosis_protocol::FLAG_ACK_REQUESTED != 0
            && !env.header.is_broadcast()
        {
            let r = if is_reack {
                node.send_reack(t, env.header.sender, env.header.msg_id)
                    .await
            } else {
                node.send_ack(t, env.header.sender, env.header.msg_id).await
            };
            return match r {
                Ok(sent) => sent,
                Err(e) => {
                    tprintln!("(ack send error: {e})");
                    false
                }
            };
        }
    }
    false
}

fn decode_stored_envelope(bytes: &[u8]) -> Result<(telegnosis_protocol::MessageHeader, Vec<u8>)> {
    match validate_received(bytes, now_ms(), None) {
        Ok(v) => Ok(v),
        Err(telegnosis_protocol::ProtocolError::Expired) => {
            let env = telegnosis_protocol::decode_envelope(bytes)?;
            if env.header.expires_ms == 0 {
                bail!("stored envelope has zero expiry");
            }
            if !telegnosis_protocol::verify(
                &bytes[..telegnosis_protocol::HEADER_LEN],
                &env.payload,
                &env.signature,
                &env.header.sender,
            ) {
                bail!("stored envelope failed signature verification");
            }
            telegnosis_protocol::validate_payload_schema(env.header.msg_type, &env.payload)?;
            Ok((env.header, env.payload))
        }
        Err(e) => Err(anyhow::anyhow!("invalid stored envelope: {e}")),
    }
}

fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let bidi = matches!(
            ch,
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{feff}'
        );
        if ch.is_control() || bidi {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

fn print_message(bytes: &[u8]) -> Result<()> {
    let (header, payload) = decode_stored_envelope(bytes)?;
    tprintln!("---");
    tprintln!("type:    {}", header.msg_type);
    tprintln!("sender:  {}", hex::encode(fingerprint8(&header.sender)));
    tprintln!("msg_id:  {}", hex::encode(header.msg_id));
    tprintln!("created: {}", display_time(header.created_ms));
    match header.msg_type {
        MessageType::Text => tprintln!("text:    {}", sanitize_terminal(&parse_text(&payload)?)),
        MessageType::SeedAnnouncement => {
            let ann = parse_seed_announcement(&payload)?;
            let seed = ann.seed;
            tprintln!("seed:    {}", seed.to_compact_string());
            tprintln!("sampler: {} count={}", ann.sampler.as_str(), ann.count);
        }
        MessageType::Capability | MessageType::Beacon => {
            if let Ok(b) = parse_beacon(&payload) {
                tprintln!(
                    "beacon:  version={} test_digest={:016x}",
                    b.version,
                    b.test_digest
                );
            }
        }
        MessageType::Ack => {
            let (id, status) = parse_ack(&payload)?;
            tprintln!("ack:     {} status={}", hex::encode(id), status);
        }
        MessageType::Error => {
            let (code, body) = parse_error(&payload)?;
            tprintln!("error:   code={} body={}", code, sanitize_terminal(&body));
        }
        MessageType::Readout => {
            if let Ok(r) = parse_readout(&payload) {
                tprintln!(
                    "readout: sampler={} seed={} ({} bytes)",
                    r.sampler.as_str(),
                    r.seed.to_compact_string(),
                    r.quantized.len()
                );
            }
        }
        MessageType::AiRequest | MessageType::AiResponse => {
            if let Ok(text) = parse_ai_payload(&payload) {
                tprintln!("ai:      {}", sanitize_terminal(&text));
            }
        }
    }
    Ok(())
}

fn cmd_peers_list(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let node = load_node(&cfg, cli.dir.as_deref())?;
    if node.peers.is_empty() {
        tprintln!("(no peers known)");
        return Ok(());
    }
    tprintln!(
        "{:<18}  {:<18}  {:<26}  beacons",
        "fingerprint",
        "name",
        "last seen"
    );
    for p in &node.peers {
        tprintln!(
            "{:<18}  {:<18}  {:<26}  {}",
            p.fingerprint_hex,
            p.name.as_deref().unwrap_or("-"),
            display_time(p.last_seen_ms),
            p.beacon_count
        );
    }
    Ok(())
}

fn cmd_outbox_list(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let node = load_node(&cfg, cli.dir.as_deref())?;
    if node.outbox.is_empty() {
        tprintln!("(outbox empty)");
        return Ok(());
    }
    tprintln!(
        "{:<34}  {:<8}  {:<7}  {:<14}  {:<20}",
        "msg_id",
        "attempts",
        "expired",
        "transport",
        "next_retry"
    );
    for e in &node.outbox {
        tprintln!(
            "{:<34}  {:<8}  {:<7}  {:<14}  {:<20}",
            e.msg_id_hex,
            e.attempts,
            e.expired,
            if e.transport_label.is_empty() {
                "-"
            } else {
                &e.transport_label
            },
            display_time(e.next_retry_ms)
        );
    }
    Ok(())
}

fn cmd_outbox_clear(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let mut node = load_node(&cfg, cli.dir.as_deref())?;
    let removed = node.clear_outbox()?;
    tprintln!("outbox cleared ({removed} entries removed)");
    Ok(())
}

fn cmd_messages_list(cli: &Cli) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let node = load_node(&cfg, cli.dir.as_deref())?;
    if node.inbox.is_empty() {
        tprintln!("(inbox empty)");
        return Ok(());
    }
    tprintln!("{:<32}  {:<28}  {:<18}", "msg_id", "type", "received");
    for e in &node.inbox {
        let (type_str, msg_id) = match hex::decode(&e.envelope_hex) {
            Ok(b) => match decode_stored_envelope(&b) {
                Ok((h, _)) => (h.msg_type.to_string(), hex::encode(h.msg_id)),
                Err(_) => {
                    tprintln!("(skipping invalid inbox entry)");
                    continue;
                }
            },
            Err(_) => {
                tprintln!("(skipping undecodable inbox entry)");
                continue;
            }
        };
        tprintln!(
            "{:<32}  {:<28}  {:<18}",
            msg_id,
            type_str,
            display_time(e.received_ms)
        );
    }
    Ok(())
}

fn cmd_messages_show(cli: &Cli, id: &str) -> Result<()> {
    let cfg = load_config_or_default(cli)?;
    let node = load_node(&cfg, cli.dir.as_deref())?;
    let target = id.to_lowercase();
    for e in &node.inbox {
        let Ok(bytes) = hex::decode(&e.envelope_hex) else {
            continue;
        };
        let Ok((h, _)) = decode_stored_envelope(&bytes) else {
            continue;
        };
        if hex::encode(h.msg_id) == target {
            print_message(&bytes)?;
            return Ok(());
        }
    }
    bail!("message not found: {id}")
}

async fn cmd_self_test() -> Result<()> {
    tprintln!("=== Telegnosis Link self-test ===");
    let mut pass = 0usize;
    let mut fail = 0usize;
    macro_rules! check {
        ($name:expr, $ok:expr, $detail:expr) => {{
            if $ok {
                tprintln!("  PASS  {} — {}", $name, $detail);
                pass += 1;
            } else {
                tprintln!("  FAIL  {} — {}", $name, $detail);
                fail += 1;
            }
        }};
    }

    let seed = Seed::new(0.285, 0.01, 1.0)?;
    let bytes = seed.to_bytes();
    check!(
        "seed serialization",
        bytes.len() == 24 && Seed::from_bytes(bytes).unwrap() == seed,
        "24 bytes round-trip"
    );

    let g = Grid::new(SamplerKind::VogelSpiral, 16);
    let a = synthesize_weights(&seed, &g);
    let b = synthesize_weights(&seed, &g);
    check!(
        "sampler determinism",
        a.weights == b.weights && a.quantized == b.quantized,
        "digest stable"
    );

    let c = synthesize_weights(&seed, &Grid::new(SamplerKind::RuleOfThirds, 1));
    check!(
        "digest varies by sampler",
        a.digest != c.digest,
        "different samplers yield distinct digests for same seed"
    );

    let id = Identity::generate();
    let msg = telegnosis_protocol::build_message(
        MessageType::Text,
        b"hello".to_vec(),
        &id,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )?;
    let wire = msg.to_wire_bytes();
    let v = validate_received(&wire, now_ms(), None);
    check!(
        "protocol round trip",
        v.is_ok(),
        "signed envelope validates"
    );

    let ann_payload = build_seed_payload(&seed, SamplerKind::VogelSpiral, 16)?;
    let msg2 = telegnosis_protocol::build_message(
        MessageType::SeedAnnouncement,
        ann_payload,
        &id,
        None,
        0,
        60_000,
        2,
        now_ms(),
    )?;
    let v2 = validate_received(&msg2.to_wire_bytes(), now_ms(), None)?;
    let ann = parse_seed_announcement(&v2.1)?;
    let ann_seed = ann.seed;
    check!(
        "seed announcement travels",
        ann_seed == seed,
        "sender/receiver agree on seed"
    );

    let loopback_ok = async {
        let (mut a, mut b) = loopback_pair("self-test", "self-test");
        if a.send(b"ping").await.is_err() {
            return false;
        }
        matches!(b.recv().await, Ok(Some(ref f)) if f == b"ping")
    }
    .await;
    check!("loopback transport", loopback_ok, "frame delivered");

    let mut wire_bad = msg.to_wire_bytes();
    wire_bad.pop();
    let rejected = validate_received(&wire_bad, now_ms(), None).is_err();
    check!(
        "corrupt envelope rejected",
        rejected,
        "truncated envelope rejected"
    );

    tprintln!("=== self-test: {pass} passed, {fail} failed ===");
    if fail > 0 {
        bail!("self-test failed");
    }
    Ok(())
}

async fn demo_transport_recv(tr: &mut telegnosis_transport::LoopbackTransport) -> Result<Vec<u8>> {
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), tr.recv())
        .await
        .map_err(|_| anyhow::anyhow!("demo transport recv timed out"))??;
    got.ok_or_else(|| anyhow::anyhow!("demo transport closed unexpectedly"))
}

async fn cmd_simulate_demo() -> Result<()> {
    tprintln!("=== Telegnosis Link simulate demo — two independent nodes over loopback ===\n");
    // RAII tempdir guards: unique 0700 directories removed on every exit path.
    let tmp_a = tempfile::Builder::new()
        .prefix("telegnosis-demo-a-")
        .tempdir()?;
    let tmp_b = tempfile::Builder::new()
        .prefix("telegnosis-demo-b-")
        .tempdir()?;
    let dir_a = tmp_a.path();
    let dir_b = tmp_b.path();
    tprintln!("state A: {:?}", dir_a);
    tprintln!("state B: {:?}\n", dir_b);

    let mut node_a = Node::create(dir_a)?;
    let mut node_b = Node::create(dir_b)?;
    node_b.upsert_peer(node_a.identity().public, Some("node-a".into()))?;
    node_a.upsert_peer(node_b.identity().public, Some("node-b".into()))?;

    tprintln!("A fingerprint: {}", node_a.fingerprint_hex());
    tprintln!("B fingerprint: {}\n", node_b.fingerprint_hex());

    let (mut tr_a, mut tr_b) = loopback_pair("demo-a", "demo-b");

    // A → B: text
    let to_b = PeerRef::PublicKey(node_b.identity().public);
    let text_outcome = node_a
        .send_text(
            &mut tr_a,
            &to_b,
            "hello from demo node A — Telegnosis Link is live",
        )
        .await?;
    tprintln!(
        "A→B text: msg_id={} sent_copies={}",
        text_outcome.msg_id_hex,
        text_outcome.sent_copies
    );

    let received = demo_transport_recv(&mut tr_b).await?;
    let (header, payload) = validate_received(&received, now_ms(), None)?;
    let text = parse_text(&payload)?;
    tprintln!(
        "B received: type={} sender={} text={:?}",
        header.msg_type,
        hex::encode(fingerprint8(&header.sender)),
        text
    );

    let mut ok = true;
    if text != "hello from demo node A — Telegnosis Link is live" {
        tprintln!("FAIL: text mismatch");
        ok = false;
    }

    // A → B: seed announcement
    let seed = Seed::new(0.285, 0.01, 1.0)?;
    let sampler = SamplerKind::RuleOfThirds;
    let sent_seed = node_a
        .send_seed(&mut tr_a, &to_b, &seed, sampler, 1u32)
        .await?;
    tprintln!(
        "A→B seed: msg_id={} sent_copies={}",
        sent_seed.msg_id_hex,
        sent_seed.sent_copies
    );

    let received_seed = demo_transport_recv(&mut tr_b).await?;
    let (header2, payload2) = validate_received(&received_seed, now_ms(), None)?;
    let ann = parse_seed_announcement(&payload2)?;
    let seed_b = ann.seed;
    let stats_a = synthesize_weights(&seed, &Grid::new(ann.sampler, 1));
    let stats_b = synthesize_weights(&seed_b, &Grid::new(ann.sampler, 1));
    tprintln!(
        "B received: type={} sender={}",
        header2.msg_type,
        hex::encode(fingerprint8(&header2.sender))
    );
    tprintln!(
        "  seed:      {} (sampler {})",
        seed_b.to_compact_string(),
        ann.sampler.as_str()
    );
    tprintln!(
        "  digest A={:016x}  digest B={:016x}",
        stats_a.digest,
        stats_b.digest
    );
    if stats_a.digest != stats_b.digest {
        tprintln!("FAIL: digest mismatch");
        ok = false;
    }

    // B → A: acknowledge (respond with an ACK)
    let ack_payload = build_ack_payload(header.msg_id, 0)?;
    let ack_wire = telegnosis_protocol::build_message(
        MessageType::Ack,
        ack_payload,
        node_b.identity(),
        Some(node_a.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )?
    .to_wire_bytes();
    tr_b.send(&ack_wire).await?;
    let received_ack = demo_transport_recv(&mut tr_a).await?;
    let (h3, p3) = validate_received(&received_ack, now_ms(), None)?;
    let (acked_id, status) = parse_ack(&p3)?;
    tprintln!(
        "A received: type={} acks msg={} status={}",
        h3.msg_type,
        hex::encode(acked_id),
        status
    );
    if hex::encode(acked_id) != text_outcome.msg_id_hex {
        tprintln!("FAIL: ack id mismatch");
        ok = false;
    }

    // Lossy demo (cosmetic): report delivery
    tprintln!("\n--- lossy link demo (harsh profile, 40% loss) ---");
    let mut recovered = false;
    for attempt in 1..=5 {
        let mut cfg = LossyConfig::harsh();
        cfg.mtu = 512; // let the raw demo text fit; loss/corruption still apply
        let (mut la, mut lb) = lossy_pair("lossy-a", "lossy-b", cfg);
        let id = Identity::generate();
        let payload = build_text_payload("retry me");
        let msg = telegnosis_protocol::build_message(
            MessageType::Text,
            payload,
            &id,
            Some([0u8; 32]),
            0,
            60_000,
            1,
            now_ms(),
        )?;
        let wire = msg.to_wire_bytes();
        la.send(&wire).await?;
        let mut got = false;
        for _ in 0..30 {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(std::time::Duration::from_millis(50), lb.recv()).await
            {
                if validate_received(&f, now_ms(), None).is_ok() {
                    got = true;
                    break;
                }
            }
        }
        if got {
            recovered = true;
            tprintln!("  attempt {}: delivered", attempt);
            break;
        }
        tprintln!("  attempt {}: no delivery (loss)", attempt);
    }
    if !recovered {
        tprintln!("  note: no delivery in 5 attempts (expected on a harsh profile); this is FEC/retry's job, not the raw link's");
    }

    tprintln!();
    if ok {
        tprintln!("=== demo PASS ===");
        Ok(())
    } else {
        tprintln!("=== demo FAIL ===");
        bail!("demo failed");
    }
}

fn render_transport_label(cfg: &Config, key: &str) -> &'static str {
    let kind = cfg
        .transports
        .get(key)
        .map(|t| t.kind.as_str())
        .unwrap_or(if key == "loopback" {
            "loopback"
        } else {
            "unknown"
        });
    match kind {
        "loopback" => "loopback (in-process)",
        "lossy" => "lossy (simulated)",
        "udp" => "udp (network)",
        "serial" => "serial (hardware)",
        _ => "unknown transport kind",
    }
}

// ---------------- main ----------------

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();
    let cli = Cli::parse();
    match &cli.command {
        Commands::Init => cmd_init(&cli),
        Commands::Pubkey => cmd_pubkey(&cli),
        Commands::KeysGenerate => cmd_keys_generate(&cli),
        Commands::ConfigValidate { path } => {
            let mut cli_for = cli.clone();
            if let Some(p) = path {
                cli_for.config = Some(p.clone());
            }
            cmd_config_validate(&cli_for)
        }
        Commands::SeedGenerate => cmd_seed_generate(),
        Commands::SeedInspect { seed } => cmd_seed_inspect(seed),
        Commands::SeedSynthesize {
            seed,
            sampler,
            count,
        } => cmd_seed_synthesize(seed, sampler, *count),
        Commands::Seed { command } => match command {
            SeedSubcommands::Generate => cmd_seed_generate(),
            SeedSubcommands::Inspect { seed } => cmd_seed_inspect(seed),
            SeedSubcommands::Synthesize {
                seed,
                sampler,
                count,
            } => cmd_seed_synthesize(seed, sampler, *count),
        },
        Commands::Peers { command } => match command {
            PeersSubcommands::List => cmd_peers_list(&cli),
        },
        Commands::OutboxList => cmd_outbox_list(&cli),
        Commands::Outbox { command } => match command {
            OutboxSubcommands::List => cmd_outbox_list(&cli),
            OutboxSubcommands::Clear => cmd_outbox_clear(&cli),
        },
        Commands::Messages { command } => match command {
            MessagesSubcommands::List => cmd_messages_list(&cli),
            MessagesSubcommands::Show { id } => cmd_messages_show(&cli, id),
        },
        Commands::SendText {
            to,
            transport,
            message,
        } => cmd_send_text(&cli, to, transport.as_deref(), message).await,
        Commands::SendSeed {
            to,
            transport,
            seed,
            sampler,
            count,
        } => cmd_send_seed(&cli, to, transport.as_deref(), seed, sampler, *count).await,
        Commands::Listen { transport, once } => cmd_listen(&cli, transport.as_deref(), *once).await,
        Commands::PeersList => cmd_peers_list(&cli),
        Commands::MessagesList => cmd_messages_list(&cli),
        Commands::MessagesShow { id } => cmd_messages_show(&cli, id),
        Commands::SelfTest => cmd_self_test().await,
        Commands::SimulateDemo => cmd_simulate_demo().await,
    }
}
