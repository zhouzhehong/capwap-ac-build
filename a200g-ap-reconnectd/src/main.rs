//! A200G AP runtime acinfo bootstrap monitor.
//!
//! Safety properties:
//! - Looks only for the two configured-in-source AP MAC addresses.
//! - Does not scan IPv4 ranges. It reads the kernel ARP and bridge FDB tables,
//!   then probes TCP/23 only for IPv4 addresses already mapped to those MACs.
//! - Runs `cm set_val 254 acinfo ...` only inside the AP's Telnet shell.
//! - Never writes persistent OID 0 and never issues `cm save`.
//! - Does not start, stop, or restart the CAPWAP AC process.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ACINFO_VALUE: &str = "1;192.168.122.2;";
const DEBUG_SHELL_COMMAND: &str = "debugshell";
const GET_ACINFO_COMMAND: &str = "cm get_val 254 acinfo";
const SET_ACINFO_COMMAND: &str = "cm set_val 254 acinfo \"1;192.168.122.2;\"";
const AP_DEVICES: [(&str, &str); 1] = [
    // AP1 is exclusively owned by the in-process C A200GBootstrap worker.
    // Rust manages AP2 only, avoiding concurrent Telnet/OID-254 writes.
    ("ap2", "10:19:65:1f:f1:b0"),
];

#[derive(Clone, Debug)]
struct Config {
    bridge_bin: PathBuf,
    arp_table: PathBuf,
    poll_interval: Duration,
    tcp_probe_timeout: Duration,
    telnet_timeout: Duration,
    retry_delay: Duration,
    runtime_check_interval: Duration,
    offline_failures: u8,
    telnet_port: u16,
    username: String,
    password: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bridge_bin: PathBuf::from("/usr/sbin/bridge"),
            arp_table: PathBuf::from("/proc/net/arp"),
            poll_interval: Duration::from_millis(1000),
            tcp_probe_timeout: Duration::from_millis(700),
            telnet_timeout: Duration::from_secs(10),
            retry_delay: Duration::from_secs(15),
            runtime_check_interval: Duration::from_secs(30),
            offline_failures: 3,
            telnet_port: 23,
            // The previous physical-AP procedure documented admin/admin.
            // Change these in the root-only config if the AP credentials differ.
            username: "admin".to_string(),
            password: "admin".to_string(),
        }
    }
}

impl Config {
    fn load(path: &Path) -> io::Result<Self> {
        let mut cfg = Self::default();
        let content = fs::read_to_string(path)?;
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw_value)) = line.split_once('=') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid config line {}: expected key=value", line_no + 1),
                ));
            };
            let value = unquote(raw_value.trim());
            match key.trim() {
                "bridge_bin" => cfg.bridge_bin = PathBuf::from(value),
                "arp_table" => cfg.arp_table = PathBuf::from(value),
                "poll_interval_ms" => cfg.poll_interval = Duration::from_millis(parse_num(&value, line_no)?),
                "tcp_probe_timeout_ms" => cfg.tcp_probe_timeout = Duration::from_millis(parse_num(&value, line_no)?),
                "telnet_timeout_seconds" => cfg.telnet_timeout = Duration::from_secs(parse_num(&value, line_no)?),
                "retry_delay_seconds" => cfg.retry_delay = Duration::from_secs(parse_num(&value, line_no)?),
                "runtime_check_interval_seconds" => cfg.runtime_check_interval = Duration::from_secs(parse_num(&value, line_no)?),
                "offline_failures" => cfg.offline_failures = parse_num(&value, line_no)?,
                "telnet_port" => cfg.telnet_port = parse_num(&value, line_no)?,
                "username" => cfg.username = value,
                "password" => cfg.password = value,
                unknown => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown config key on line {}: {unknown}", line_no + 1),
                    ));
                }
            }
        }
        if cfg.poll_interval < Duration::from_millis(250)
            || cfg.tcp_probe_timeout < Duration::from_millis(100)
            || cfg.offline_failures == 0
            || cfg.runtime_check_interval < Duration::from_secs(5)
            || cfg.telnet_port == 0
            || cfg.username.is_empty()
            || cfg.password.is_empty()
            || (cfg.username.contains('\r') || cfg.username.contains('\n'))
            || (cfg.password.contains('\r') || cfg.password.contains('\n'))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unsafe or invalid configuration value"));
        }
        Ok(cfg)
    }
}

fn unquote(input: &str) -> String {
    let s = input.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_num<T: std::str::FromStr>(value: &str, line_no: usize) -> io::Result<T> {
    value.parse().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid number on line {}", line_no + 1))
    })
}

fn log(level: &str, message: &str) {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("[{seconds}][{level}] {message}");
}

fn normalize_mac(value: &str) -> Option<String> {
    let s = value.trim().to_ascii_lowercase().replace('-', ":");
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    Some(parts.join(":"))
}

fn target_macs() -> HashSet<String> {
    AP_DEVICES.iter().filter_map(|(_, mac)| normalize_mac(mac)).collect()
}

fn parse_fdb_macs(text: &str, targets: &HashSet<String>) -> HashSet<String> {
    let mut found = HashSet::new();
    for line in text.lines() {
        if let Some(first) = line.split_whitespace().next() {
            if let Some(mac) = normalize_mac(first) {
                if targets.contains(&mac) {
                    found.insert(mac);
                }
            }
        }
    }
    found
}

/// Read only kernel ARP rows whose hardware address exactly matches one of
/// the two AP MACs. No address range or subnet is enumerated or probed.
fn parse_arp_by_target_mac(text: &str, targets: &HashSet<String>) -> HashMap<String, Vec<Ipv4Addr>> {
    let mut found: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<Ipv4Addr>() else { continue };
        let flags = fields[2].trim_start_matches("0x");
        if u32::from_str_radix(flags, 16).unwrap_or(0) == 0 {
            continue;
        }
        let Some(mac) = normalize_mac(fields[3]) else { continue };
        if targets.contains(&mac) {
            let entry = found.entry(mac).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }
    found
}

fn read_network_snapshot(cfg: &Config, targets: &HashSet<String>) -> io::Result<(HashSet<String>, HashMap<String, Vec<Ipv4Addr>>)> {
    let output = Command::new(&cfg.bridge_bin)
        .args(["fdb", "show"])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("bridge fdb show failed with status {}", output.status),
        ));
    }
    let fdb_text = String::from_utf8_lossy(&output.stdout);
    let fdb = parse_fdb_macs(&fdb_text, targets);
    let arp_text = fs::read_to_string(&cfg.arp_table)?;
    let arp = parse_arp_by_target_mac(&arp_text, targets);
    Ok((fdb, arp))
}

fn tcp_port_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// Return the current, resolved neighbor MAC for an exact IPv4 address.
fn arp_mac_for_ip(text: &str, ip: Ipv4Addr) -> Option<String> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] != ip.to_string() {
            continue;
        }
        let flags = fields[2].trim_start_matches("0x");
        if u32::from_str_radix(flags, 16).unwrap_or(0) == 0 {
            return None;
        }
        return normalize_mac(fields[3]);
    }
    None
}

/// Verify the kernel neighbor mapping after TCP connect and before Telnet credentials.
fn verify_connected_neighbor(cfg: &Config, ip: Ipv4Addr, expected_mac: &str) -> io::Result<()> {
    let expected = normalize_mac(expected_mac).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid expected AP MAC")
    })?;
    let arp_text = fs::read_to_string(&cfg.arp_table)?;
    let actual = arp_mac_for_ip(&arp_text, ip);
    if actual.as_deref() != Some(expected.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing Telnet to {ip}: current ARP MAC {:?} does not match target {}", actual, expected),
        ));
    }
    Ok(())
}

#[derive(Default, Debug)]
struct ApState {
    last_ip: Option<Ipv4Addr>,
    port_open: bool,
    offline_count: u8,
    bootstrapped: bool,
    next_retry: Option<Instant>,
    next_runtime_check: Option<Instant>,
}

impl ApState {
    fn mark_port_closed(&mut self, offline_failures: u8) {
        self.offline_count = self.offline_count.saturating_add(1);
        if self.offline_count >= offline_failures {
            if self.port_open || self.bootstrapped {
                log("INFO", "AP Telnet became unavailable; waiting for its next boot");
            }
            self.port_open = false;
            self.bootstrapped = false;
            self.next_retry = None;
            self.next_runtime_check = None;
        }
    }

    fn mark_port_open(&mut self, ip: Ipv4Addr) {
        self.offline_count = 0;
        if self.last_ip != Some(ip) {
            self.last_ip = Some(ip);
            self.bootstrapped = false;
            self.next_retry = None;
            self.next_runtime_check = None;
        }
        if !self.port_open {
            log("INFO", &format!("AP management Telnet is reachable at {ip}"));
        }
        self.port_open = true;
    }
}

fn clean_terminal_text(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(c) = chars.next() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
enum TelnetState {
    Data,
    Iac,
    Will,
    Wont,
    Do,
    Dont,
    Subnegotiation,
    SubnegotiationIac,
}

struct TelnetSession {
    stream: TcpStream,
    state: TelnetState,
}

impl TelnetSession {
    fn connect(ip: Ipv4Addr, expected_mac: &str, cfg: &Config) -> io::Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(ip), cfg.telnet_port);
        let stream = TcpStream::connect_timeout(&addr, cfg.tcp_probe_timeout.max(Duration::from_secs(2)))?;
        // The IP-to-MAC row may have changed since the monitoring snapshot.
        // Refuse the session before sending login/password or any CMO command.
        verify_connected_neighbor(cfg, ip, expected_mac)?;
        stream.set_read_timeout(Some(Duration::from_millis(200)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        Ok(Self { stream, state: TelnetState::Data })
    }

    fn send_line(&mut self, text: &str) -> io::Result<()> {
        self.stream.write_all(text.as_bytes())?;
        self.stream.write_all(b"\r\n")?;
        self.stream.flush()
    }

    fn decode_telnet(&mut self, raw: &[u8]) -> io::Result<Vec<u8>> {
        let mut text = Vec::with_capacity(raw.len());
        for &byte in raw {
            match self.state {
                TelnetState::Data => {
                    if byte == 255 { self.state = TelnetState::Iac; } else { text.push(byte); }
                }
                TelnetState::Iac => {
                    self.state = match byte {
                        255 => { text.push(255); TelnetState::Data }
                        251 => TelnetState::Will,
                        252 => TelnetState::Wont,
                        253 => TelnetState::Do,
                        254 => TelnetState::Dont,
                        250 => TelnetState::Subnegotiation,
                        _ => TelnetState::Data,
                    };
                }
                TelnetState::Will => {
                    // Accept server ECHO and SUPPRESS-GO-AHEAD only.
                    let reply = if byte == 1 || byte == 3 { [255, 253, byte] } else { [255, 254, byte] };
                    self.stream.write_all(&reply)?;
                    self.state = TelnetState::Data;
                }
                TelnetState::Wont => self.state = TelnetState::Data,
                TelnetState::Do => {
                    // We only offer SUPPRESS-GO-AHEAD; no terminal-side ECHO.
                    let reply = if byte == 3 { [255, 251, byte] } else { [255, 252, byte] };
                    self.stream.write_all(&reply)?;
                    self.state = TelnetState::Data;
                }
                TelnetState::Dont => self.state = TelnetState::Data,
                TelnetState::Subnegotiation => {
                    if byte == 255 { self.state = TelnetState::SubnegotiationIac; }
                }
                TelnetState::SubnegotiationIac => {
                    self.state = if byte == 240 { TelnetState::Data } else { TelnetState::Subnegotiation };
                }
            }
        }
        Ok(text)
    }

    fn read_more(&mut self, timeout: Duration) -> io::Result<Option<String>> {
        let deadline = Instant::now() + timeout;
        let mut output = Vec::new();
        let mut buffer = [0u8; 2048];
        while Instant::now() < deadline {
            match self.stream.read(&mut buffer) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "AP closed Telnet connection")),
                Ok(n) => {
                    output.extend(self.decode_telnet(&buffer[..n])?);
                    if !output.is_empty() {
                        return Ok(Some(clean_terminal_text(&output)));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn login(&mut self, cfg: &Config) -> io::Result<()> {
        let deadline = Instant::now() + cfg.telnet_timeout;
        let mut transcript = String::new();
        let mut username_sent = false;
        let mut password_sent = false;
        while Instant::now() < deadline {
            if has_auth_failure(&transcript) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "AP rejected Telnet credentials"));
            }
            let lower = transcript.to_ascii_lowercase();
            if !username_sent && (lower.contains("login:") || lower.contains("username:") || lower.contains("user name:")) {
                self.send_line(&cfg.username)?;
                username_sent = true;
                transcript.clear();
                continue;
            }
            if !password_sent && (lower.contains("password:") || lower.contains("password :") || lower.contains("passwd:")) {
                self.send_line(&cfg.password)?;
                password_sent = true;
                transcript.clear();
                continue;
            }
            if looks_like_shell_prompt(&transcript) && (!lower.contains("password:") && !lower.contains("login:")) {
                return Ok(());
            }
            match self.read_more(Duration::from_millis(400))? {
                Some(chunk) => transcript.push_str(&chunk),
                None => continue,
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "AP Telnet authentication/prompt timeout"))
    }

    fn enter_debug_shell(&mut self, timeout: Duration) -> io::Result<()> {
        self.send_line(DEBUG_SHELL_COMMAND)?;
        let deadline = Instant::now() + timeout;
        let mut transcript = String::new();
        while Instant::now() < deadline {
            if transcript.len() > 65_536 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "AP debugshell output exceeded 64 KiB"));
            }
            if looks_like_debug_shell_prompt(&transcript) {
                log("INFO", "AP Telnet session entered debugshell");
                return Ok(());
            }
            match self.read_more(Duration::from_millis(350))? {
                Some(chunk) => transcript.push_str(&chunk),
                None => continue,
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "AP debugshell prompt timeout"))
    }

    fn command(&mut self, command: &str, timeout: Duration) -> io::Result<String> {
        self.send_line(command)?;
        let deadline = Instant::now() + timeout;
        let mut transcript = String::new();
        while Instant::now() < deadline {
            if transcript.len() > 65_536 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "AP command output exceeded 64 KiB"));
            }
            if looks_like_shell_prompt(&transcript) {
                return Ok(transcript);
            }
            match self.read_more(Duration::from_millis(350))? {
                Some(chunk) => transcript.push_str(&chunk),
                None => continue,
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("AP command timed out: {command}")))
    }
}

fn has_auth_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("login incorrect") || lower.contains("authentication failed") || lower.contains("login failed") || lower.contains("access denied")
}

fn looks_like_debug_shell_prompt(text: &str) -> bool {
    let line = text
        .split(|c| c == '\r' || c == '\n')
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim();
    if line.is_empty() || line.len() > 128 {
        return false;
    }
    // Do not accept a hostname-style H3C CLI prompt such as "A200G#".
    // Require a Unix-shell-shaped prompt: bare #/$, root@host:...#/$, or
    // an absolute-path prompt such as /# or /root$.
    if line == "#" || line == "$" || line.starts_with("root@") {
        return true;
    }
    (line.starts_with('/') || line.contains(":/")) && matches!(line.chars().last(), Some('#' | '$'))
}

fn looks_like_shell_prompt(text: &str) -> bool {
    let line = text
        .split(|c| c == '\r' || c == '\n')
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim();
    if line.is_empty() || line.len() > 128 {
        return false;
    }
    matches!(line.chars().last(), Some('#' | '>' | '$'))
}

#[derive(Debug)]
enum BootstrapResult {
    AlreadyCorrect,
    SetAndVerified,
}

fn ensure_runtime_acinfo(ip: Ipv4Addr, expected_mac: &str, cfg: &Config) -> io::Result<BootstrapResult> {
    let mut telnet = TelnetSession::connect(ip, expected_mac, cfg)?;
    telnet.login(cfg)?;
    telnet.enter_debug_shell(cfg.telnet_timeout)?;
    let before = telnet.command(GET_ACINFO_COMMAND, cfg.telnet_timeout)?;
    if before.contains(ACINFO_VALUE) {
        return Ok(BootstrapResult::AlreadyCorrect);
    }

    log("INFO", &format!("AP {ip}: runtime acinfo is absent or incorrect; writing volatile OID 254"));
    let _set_output = telnet.command(SET_ACINFO_COMMAND, cfg.telnet_timeout)?;
    let after = telnet.command(GET_ACINFO_COMMAND, cfg.telnet_timeout)?;
    if !after.contains(ACINFO_VALUE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("AP {ip}: cm get_val 254 acinfo did not return the required value after set_val"),
        ));
    }
    Ok(BootstrapResult::SetAndVerified)
}

fn candidate_ips(mac: &str, arp: &HashMap<String, Vec<Ipv4Addr>>) -> Vec<Ipv4Addr> {
    // Only use a current kernel ARP row that maps this exact MAC to the IP.
    // Do not fall back to a remembered IP: it might have been reassigned.
    arp.get(mac).cloned().unwrap_or_default()
}

fn process_ap(label: &str, mac: &str, cfg: &Config, fdb: &HashSet<String>, arp: &HashMap<String, Vec<Ipv4Addr>>, state: &mut ApState) {
    let fdb_seen = fdb.contains(mac);
    let arp_ips = arp.get(mac);
    if !fdb_seen && arp_ips.is_none() {
        state.mark_port_closed(cfg.offline_failures);
        return;
    }
    let ips = candidate_ips(mac, arp);
    if ips.is_empty() {
        // The MAC may already be visible in bridge FDB, but until the kernel
        // has an IP<->MAC neighbor row there is no safe address to contact.
        return;
    }

    let mut open_ip = None;
    for ip in ips {
        if tcp_port_open(ip, cfg.telnet_port, cfg.tcp_probe_timeout) {
            open_ip = Some(ip);
            break;
        }
    }
    let Some(ip) = open_ip else {
        state.mark_port_closed(cfg.offline_failures);
        return;
    };

    state.mark_port_open(ip);
    let now = Instant::now();
    if state.next_retry.map_or(false, |deadline| now < deadline) {
        return;
    }
    if state.bootstrapped && state.next_runtime_check.map_or(false, |deadline| now < deadline) {
        return;
    }

    log("INFO", &format!("{label} ({mac}) is online; checking runtime acinfo through Telnet at {ip}"));
    match ensure_runtime_acinfo(ip, mac, cfg) {
        Ok(BootstrapResult::AlreadyCorrect) => {
            log("INFO", &format!("{label} ({mac}): runtime acinfo already correct; no write performed"));
            state.bootstrapped = true;
            state.next_retry = None;
            state.next_runtime_check = Some(Instant::now() + cfg.runtime_check_interval);
        }
        Ok(BootstrapResult::SetAndVerified) => {
            log("INFO", &format!("{label} ({mac}): volatile OID 254 acinfo set and read-back verified; AP should send CAPWAP Discovery"));
            state.bootstrapped = true;
            state.next_retry = None;
            state.next_runtime_check = Some(Instant::now() + cfg.runtime_check_interval);
        }
        Err(e) => {
            log("WARN", &format!("{label} ({mac}) bootstrap attempt failed: {e}; retrying after {}s", cfg.retry_delay.as_secs()));
            state.next_retry = Some(Instant::now() + cfg.retry_delay);
            state.next_runtime_check = None;
        }
    }
}

fn run(config_path: &Path) -> io::Result<()> {
    let cfg = Config::load(config_path)?;
    let targets = target_macs();
    let mut states: HashMap<String, ApState> = AP_DEVICES
        .iter()
        .map(|(_, mac)| (mac.to_string(), ApState::default()))
        .collect();

    log("INFO", "A200G AP reconnect monitor started; AC process will not be restarted");
    for (label, mac) in AP_DEVICES {
        log("INFO", &format!("watching {label}: {mac}"));
    }
    log("INFO", &format!("AC runtime target: cm set_val 254 acinfo \"{ACINFO_VALUE}\"; persistent OID 0 and cm save are disabled"));

    let mut last_snapshot_error: Option<Instant> = None;
    loop {
        match read_network_snapshot(&cfg, &targets) {
            Ok((fdb, arp)) => {
                for (label, mac) in AP_DEVICES {
                    if let Some(state) = states.get_mut(mac) {
                        process_ap(label, mac, &cfg, &fdb, &arp, state);
                    }
                }
            }
            Err(e) => {
                if last_snapshot_error.map_or(true, |last| last.elapsed() >= Duration::from_secs(30)) {
                    log("ERROR", &format!("cannot read bridge FDB/ARP tables: {e}"));
                    last_snapshot_error = Some(Instant::now());
                }
            }
        }
        thread::sleep(cfg.poll_interval);
    }
}

fn main() {
    let mut config = PathBuf::from("/etc/a200g-ap-reconnectd.conf");
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(path) = args.next() { config = PathBuf::from(path); }
                else { eprintln!("--config requires a path"); std::process::exit(2); }
            }
            "--help" | "-h" => {
                println!("Usage: a200g-ap-reconnectd [--config PATH]\nWatches only the two built-in A200G MAC addresses and repairs runtime OID 254 over AP Telnet.");
                return;
            }
            unknown => { eprintln!("unknown argument: {unknown}"); std::process::exit(2); }
        }
    }
    if let Err(e) = run(&config) {
        log("FATAL", &format!("{e}"));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn only_ap2_is_watched_because_the_c_ac_owns_ap1() {
        let targets = target_macs();
        assert_eq!(targets.len(), 1);
        assert!(targets.contains("10:19:65:1f:f1:b0"));
        assert!(!targets.contains("10:19:65:20:3d:4f"));
        assert!(!targets.contains("10:19:65:1f:f1:80"));
    }

    #[test]
    fn fdb_parser_requires_exact_mac_match() {
        let targets = target_macs();
        let text = "10:19:65:1f:f1:80 dev lan1 master br-lan\n10:19:65:1f:f1:b0 dev lan2 master br-lan\n10:19:65:20:3d:4f dev lan3 master br-lan\n";
        let found = parse_fdb_macs(text, &targets);
        assert_eq!(found.len(), 1);
        assert!(found.contains("10:19:65:1f:f1:b0"));
        assert!(!found.contains("10:19:65:20:3d:4f"));
    }

    #[test]
    fn arp_parser_maps_only_target_macs_without_subnet_scanning() {
        let targets = target_macs();
        let text = "IP address HW type Flags HW address Mask Device\n192.168.122.11 0x1 0x2 10:19:65:1f:f1:b0 * br-lan\n192.168.122.12 0x1 0x2 10:19:65:20:3d:4f * br-lan\n192.168.122.13 0x1 0x2 aa:bb:cc:dd:ee:ff * br-lan\n192.168.122.14 0x1 0x0 10:19:65:1f:f1:80 * br-lan\n";
        let arp = parse_arp_by_target_mac(text, &targets);
        assert_eq!(arp.len(), 1);
        assert_eq!(arp.get("10:19:65:1f:f1:b0").unwrap(), &vec![Ipv4Addr::new(192, 168, 122, 11)]);
        assert!(!arp.contains_key("10:19:65:20:3d:4f"));
    }

    #[test]
    fn shell_prompt_detector_ignores_command_output_and_accepts_common_prompts() {
        assert!(!looks_like_shell_prompt("1;192.168.122.2;"));
        assert!(looks_like_shell_prompt("A200G#"));
        assert!(looks_like_shell_prompt("root@A200G:~#"));
        assert!(looks_like_shell_prompt("A200G>"));
        assert!(!looks_like_debug_shell_prompt("A200G>"));
        assert!(looks_like_debug_shell_prompt("#"));
        assert!(looks_like_debug_shell_prompt("root@A200G:~#"));
        assert!(looks_like_debug_shell_prompt("/#"));
        assert!(!looks_like_debug_shell_prompt("A200G#"));
        assert!(!looks_like_debug_shell_prompt("1;192.168.122.2;"));
    }

    #[test]
    fn acinfo_set_is_volatile_and_exact() {
        assert_eq!(DEBUG_SHELL_COMMAND, "debugshell");
        assert_eq!(GET_ACINFO_COMMAND, "cm get_val 254 acinfo");
        assert_eq!(SET_ACINFO_COMMAND, "cm set_val 254 acinfo \"1;192.168.122.2;\"");
        assert!(!SET_ACINFO_COMMAND.contains("cm save"));
        assert!(!SET_ACINFO_COMMAND.contains("set_val 0"));
    }

    fn test_config(port: u16) -> (Config, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "a200g-ap-reconnectd-test-{}-{port}.arp",
            std::process::id()
        ));
        fs::write(
            &path,
            format!(
                "IP address HW type Flags HW address Mask Device\\n127.0.0.1 0x1 0x2 {} * lo\\n",
                AP_DEVICES[0].1
            ),
        )
        .unwrap();
        (
            Config {
                telnet_port: port,
                arp_table: path.clone(),
                ..Config::default()
            },
            path,
        )
    }

    #[test]
    fn connected_telnet_peer_must_match_the_target_mac_before_login() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut one = [0u8; 1];
            // The client must close on MAC mismatch without sending credentials.
            assert_eq!(stream.read(&mut one).unwrap_or(0), 0);
        });
        let path = std::env::temp_dir().join(format!(
            "a200g-ap-reconnectd-mismatch-{}-{port}.arp",
            std::process::id()
        ));
        fs::write(
            &path,
            "IP address HW type Flags HW address Mask Device\\n127.0.0.1 0x1 0x2 10:19:65:20:3d:4f * lo\\n",
        )
        .unwrap();
        let cfg = Config { telnet_port: port, arp_table: path.clone(), ..Config::default() };
        let result = TelnetSession::connect(Ipv4Addr::LOCALHOST, AP_DEVICES[0].1, &cfg);
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        server.join().unwrap();
        let _ = fs::remove_file(path);
    }

    fn read_telnet_line(stream: &mut TcpStream) -> io::Result<String> {
        let mut bytes = Vec::new();
        let mut one = [0u8; 1];
        loop {
            stream.read_exact(&mut one)?;
            if one[0] == b'\n' { break; }
            if one[0] != b'\r' { bytes.push(one[0]); }
            if bytes.len() > 4096 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "mock Telnet line too long"));
            }
        }
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    #[test]
    fn telnet_bootstrap_sets_only_runtime_oid_254_and_verifies_it() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.write_all(b"login:").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), "admin");
            stream.write_all(b"Password:").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), "admin");
            stream.write_all(b"\r\nA200G>").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), DEBUG_SHELL_COMMAND);
            stream.write_all(b"\r\nroot@A200G:~#").unwrap();

            assert_eq!(read_telnet_line(&mut stream).unwrap(), GET_ACINFO_COMMAND);
            stream.write_all(b"\r\nget error!\r\nroot@A200G:~#").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), SET_ACINFO_COMMAND);
            stream.write_all(b"\r\nOK\r\nroot@A200G:~#").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), GET_ACINFO_COMMAND);
            stream.write_all(format!("\r\n{ACINFO_VALUE}\r\nroot@A200G:~#").as_bytes()).unwrap();
        });
        let (cfg, arp_file) = test_config(port);
        let result = ensure_runtime_acinfo(Ipv4Addr::LOCALHOST, AP_DEVICES[0].1, &cfg).unwrap();
        assert!(matches!(result, BootstrapResult::SetAndVerified));
        server.join().unwrap();
        let _ = fs::remove_file(arp_file);
    }

    #[test]
    fn telnet_bootstrap_does_not_rewrite_an_already_correct_runtime_value() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.write_all(b"login:").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), "admin");
            stream.write_all(b"Password:").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), "admin");
            stream.write_all(b"\r\nA200G>").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), DEBUG_SHELL_COMMAND);
            stream.write_all(b"\r\nroot@A200G:~#").unwrap();
            assert_eq!(read_telnet_line(&mut stream).unwrap(), GET_ACINFO_COMMAND);
            stream.write_all(format!("\r\n{ACINFO_VALUE}\r\nroot@A200G:~#").as_bytes()).unwrap();
        });
        let (cfg, arp_file) = test_config(port);
        let result = ensure_runtime_acinfo(Ipv4Addr::LOCALHOST, AP_DEVICES[0].1, &cfg).unwrap();
        assert!(matches!(result, BootstrapResult::AlreadyCorrect));
        server.join().unwrap();
        let _ = fs::remove_file(arp_file);
    }
}
