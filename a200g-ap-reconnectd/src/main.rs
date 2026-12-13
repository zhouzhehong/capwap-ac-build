//! A200G AP runtime acinfo bootstrap monitor.
//!
//! Safety properties:
//! - Looks only for the two configured-in-source AP MAC addresses.
//! - Does not scan IPv4 ranges. It reads kernel ARP and optional bridge FDB
//!   tables, and probes only exact-MAC addresses. AP2's known factory IP may
//!   be tested through a temporary, MAC-specific RTNETLINK neighbor entry.
//! - Runs `cm set_val 254 acinfo ...` only inside the AP's Telnet shell.
//! - Never writes persistent OID 0 and never issues `cm save`.
//! - Uses Linux NETLINK_ROUTE directly, never shells out to "ip neigh".
//! - Does not start, stop, or restart the CAPWAP AC process.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::os::unix::fs::PermissionsExt;

const ACINFO_VALUE: &str = "1;192.168.122.2;";
const DEBUG_SHELL_COMMAND: &str = "debugshell";
const GET_ACINFO_COMMAND: &str = "cm get_val 254 acinfo";
const SET_ACINFO_COMMAND: &str = "cm set_val 254 acinfo \"1;192.168.122.2;\"";
const AP_DEVICES: [(&str, &str); 2] = [
    ("ap1", "10:19:65:20:3d:4f"),
    ("ap2", "10:19:65:1f:f1:b0"),
];

// Linux rtnetlink constants: RTM_NEWNEIGH + NDA_DST/NDA_LLADDR.
const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const NETLINK_ROUTE: c_int = 0;
const RTM_NEWNEIGH: u16 = 28;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
const RTN_UNICAST: u8 = 1;
static FDB_FALLBACK_LOGGED: AtomicBool = AtomicBool::new(false);
static NETLINK_SEQUENCE: AtomicU32 = AtomicU32::new(1);

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

extern "C" {
    fn socket(domain: c_int, socket_type: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const c_void, address_len: u32) -> c_int;
    fn sendto(
        fd: c_int,
        buffer: *const c_void,
        length: usize,
        flags: c_int,
        address: *const c_void,
        address_len: u32,
    ) -> isize;
    fn recv(fd: c_int, buffer: *mut c_void, length: usize, flags: c_int) -> isize;
    fn if_nametoindex(interface: *const i8) -> u32;
}

#[derive(Clone, Debug)]
struct Config {
    bridge_bin: PathBuf,
    arp_table: PathBuf,
    management_interface: String,
    assignment_file: PathBuf,
    management_ip_start: u8,
    management_ip_end: u8,
    poll_interval: Duration,
    tcp_probe_timeout: Duration,
    telnet_timeout: Duration,
    retry_delay: Duration,
    runtime_check_interval: Duration,
    address_check_interval: Duration,
    factory_probe_interval: Duration,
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
            management_interface: "eth0.2".to_string(),
            assignment_file: PathBuf::from("/etc/a200g-ap-reconnectd.ap2-ip"),
            management_ip_start: 240,
            management_ip_end: 250,
            poll_interval: Duration::from_millis(1000),
            tcp_probe_timeout: Duration::from_millis(700),
            telnet_timeout: Duration::from_secs(10),
            retry_delay: Duration::from_secs(15),
            runtime_check_interval: Duration::from_secs(30),
            address_check_interval: Duration::from_secs(3),
            factory_probe_interval: Duration::from_secs(60),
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
                // Accept old installed configs without executing the legacy
                // external iproute2 binary. Neighbor changes use rtnetlink.
                "ip_bin" => {},
                "management_interface" => cfg.management_interface = value,
                "assignment_file" => cfg.assignment_file = PathBuf::from(value),
                "management_ip_start" => cfg.management_ip_start = parse_num(&value, line_no)?,
                "management_ip_end" => cfg.management_ip_end = parse_num(&value, line_no)?,
                "poll_interval_ms" => cfg.poll_interval = Duration::from_millis(parse_num(&value, line_no)?),
                "tcp_probe_timeout_ms" => cfg.tcp_probe_timeout = Duration::from_millis(parse_num(&value, line_no)?),
                "telnet_timeout_seconds" => cfg.telnet_timeout = Duration::from_secs(parse_num(&value, line_no)?),
                "retry_delay_seconds" => cfg.retry_delay = Duration::from_secs(parse_num(&value, line_no)?),
                "runtime_check_interval_seconds" => cfg.runtime_check_interval = Duration::from_secs(parse_num(&value, line_no)?),
                "address_check_interval_seconds" => cfg.address_check_interval = Duration::from_secs(parse_num(&value, line_no)?),
                "factory_probe_interval_seconds" => cfg.factory_probe_interval = Duration::from_secs(parse_num(&value, line_no)?),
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
            || cfg.address_check_interval < Duration::from_secs(1)
            || cfg.address_check_interval > Duration::from_secs(60)
            || cfg.factory_probe_interval < Duration::from_secs(15)
            || cfg.factory_probe_interval > Duration::from_secs(600)
            || cfg.telnet_port == 0
            || cfg.management_ip_start < 3
            || cfg.management_ip_end > 254
            || cfg.management_ip_start > cfg.management_ip_end
            || cfg.management_interface.is_empty()
            || !cfg.management_interface.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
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

fn note_fdb_fallback(reason: &str) {
    if !FDB_FALLBACK_LOGGED.swap(true, Ordering::Relaxed) {
        log("WARN", &format!("optional bridge FDB unavailable ({reason}); continuing with exact-MAC ARP lookup"));
    }
}

fn read_network_snapshot(cfg: &Config, targets: &HashSet<String>) -> io::Result<(HashSet<String>, HashMap<String, Vec<Ipv4Addr>>)> {
    // The AP management interface may be a routed VLAN (eth0.2), not a
    // bridge port. FDB absence or an empty FDB must never block ARP discovery.
    let fdb = match Command::new(&cfg.bridge_bin)
        .args(["fdb", "show"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let fdb_text = String::from_utf8_lossy(&output.stdout);
            let parsed = parse_fdb_macs(&fdb_text, targets);
            if parsed.is_empty() {
                note_fdb_fallback("no matching AP entries (or non-bridge VLAN)");
            }
            parsed
        }
        Ok(output) => {
            note_fdb_fallback(&format!("command exited with {}", output.status));
            HashSet::new()
        }
        Err(error) => {
            note_fdb_fallback(&error.to_string());
            HashSet::new()
        }
    };

    let arp_text = fs::read_to_string(&cfg.arp_table)?;
    let arp = parse_arp_by_target_mac(&arp_text, targets);
    Ok((fdb, arp))
}

fn tcp_port_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

#[derive(Default, Debug)]
struct ApState {
    last_ip: Option<Ipv4Addr>,
    port_open: bool,
    offline_count: u8,
    bootstrapped: bool,
    next_retry: Option<Instant>,
    next_runtime_check: Option<Instant>,
    next_address_check: Option<Instant>,
    next_factory_probe: Option<Instant>,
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
            self.next_address_check = None;
            // Keep the factory-probe throttle while AP2 is offline.
        }
    }

    fn mark_port_open(&mut self, ip: Ipv4Addr) {
        self.offline_count = 0;
        if self.last_ip != Some(ip) {
            self.last_ip = Some(ip);
            self.bootstrapped = false;
            self.next_retry = None;
            self.next_runtime_check = None;
            self.next_address_check = None;
            self.next_factory_probe = None;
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
    fn connect(ip: Ipv4Addr, cfg: &Config) -> io::Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(ip), cfg.telnet_port);
        let stream = TcpStream::connect_timeout(&addr, cfg.tcp_probe_timeout.max(Duration::from_secs(2)))?;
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

fn ensure_runtime_acinfo(ip: Ipv4Addr, cfg: &Config) -> io::Result<BootstrapResult> {
    let mut telnet = TelnetSession::connect(ip, cfg)?;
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

fn parse_arp_owners(text: &str) -> HashMap<Ipv4Addr, String> {
    let mut owners = HashMap::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<Ipv4Addr>() else { continue };
        let flags = fields[2].trim_start_matches("0x");
        if u32::from_str_radix(flags, 16).unwrap_or(0) == 0 {
            continue;
        }
        if let Some(mac) = normalize_mac(fields[3]) {
            owners.insert(ip, mac);
        }
    }
    owners
}

fn is_management_subnet(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 192 && octets[1] == 168 && octets[2] == 122
}

fn choose_management_ip(
    start: u8,
    end: u8,
    used: &HashSet<Ipv4Addr>,
    seed: u64,
) -> Option<Ipv4Addr> {
    if start > end || start < 3 || end > 254 {
        return None;
    }
    let count = u64::from(end - start) + 1;
    let first = seed % count;
    for offset in 0..count {
        let octet = start + ((first + offset) % count) as u8;
        let candidate = Ipv4Addr::new(192, 168, 122, octet);
        if candidate != Ipv4Addr::new(192, 168, 122, 1)
            && candidate != Ipv4Addr::new(192, 168, 122, 2)
            && !used.contains(&candidate)
        {
            return Some(candidate);
        }
    }
    None
}

fn load_or_allocate_ap2_ip(cfg: &Config) -> io::Result<Ipv4Addr> {
    if cfg.assignment_file.exists() {
        let text = fs::read_to_string(&cfg.assignment_file)?;
        let ip = text.trim().parse::<Ipv4Addr>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "AP2 assignment file contains an invalid IPv4 address")
        })?;
        let octet = ip.octets()[3];
        if !is_management_subnet(ip)
            || octet < cfg.management_ip_start
            || octet > cfg.management_ip_end
            || ip == Ipv4Addr::new(192, 168, 122, 1)
            || ip == Ipv4Addr::new(192, 168, 122, 2)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AP2 assignment file is outside the configured 192.168.122.x pool",
            ));
        }
        return Ok(ip);
    }

    let arp_text = fs::read_to_string(&cfg.arp_table)?;
    let owners = parse_arp_owners(&arp_text);
    // If AP2 already has an address in the configured pool, adopt it rather
    // than changing a live device just because the helper's state file is new.
    if let Some((ip, _)) = owners.iter().find(|(ip, mac)| {
        mac.as_str() == AP_DEVICES[1].1
            && is_management_subnet(**ip)
            && ip.octets()[3] >= cfg.management_ip_start
            && ip.octets()[3] <= cfg.management_ip_end
    }) {
        persist_assignment(&cfg.assignment_file, *ip)?;
        return Ok(*ip);
    }

    let used: HashSet<Ipv4Addr> = owners.keys().copied().collect();
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
        ^ u64::from(std::process::id());
    let ip = choose_management_ip(cfg.management_ip_start, cfg.management_ip_end, &used, seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no free address in configured AP2 management pool"))?;
    persist_assignment(&cfg.assignment_file, ip)?;
    Ok(ip)
}

fn persist_assignment(path: &Path, ip: Ipv4Addr) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp);
    fs::write(&tmp_path, format!("{ip}\n"))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn append_netlink_attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let attribute_len = 4 + value.len();
    message.extend_from_slice(&(attribute_len as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    while message.len() % 4 != 0 {
        message.push(0);
    }
}

/// Pure RTM_NEWNEIGH request builder. Host regression tests validate the
/// Linux rtnetlink wire layout before the MIPS binary is produced.
fn build_neighbor_message(
    ip: Ipv4Addr,
    mac: &str,
    interface_index: u32,
    sequence: u32,
    port_id: u32,
) -> io::Result<Vec<u8>> {
    let normalized = normalize_mac(mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid neighbor MAC address"))?;
    let octets: Vec<u8> = normalized
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect::<Result<_, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid neighbor MAC address"))?;

    let mut message = vec![0u8; 16];
    // struct ndmsg: family, pad, ifindex, state, flags, type.
    message.push(2); // AF_INET
    message.push(0);
    message.extend_from_slice(&0u16.to_ne_bytes());
    message.extend_from_slice(&(interface_index as i32).to_ne_bytes());
    message.extend_from_slice(&NUD_PERMANENT.to_ne_bytes());
    message.push(0);
    message.push(RTN_UNICAST);
    append_netlink_attribute(&mut message, NDA_DST, &ip.octets());
    append_netlink_attribute(&mut message, NDA_LLADDR, &octets);

    let length = message.len() as u32;
    message[0..4].copy_from_slice(&length.to_ne_bytes());
    message[4..6].copy_from_slice(&RTM_NEWNEIGH.to_ne_bytes());
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    message[8..12].copy_from_slice(&sequence.to_ne_bytes());
    message[12..16].copy_from_slice(&port_id.to_ne_bytes());
    Ok(message)
}

/// Install or replace one exact IPv4-to-MAC neighbor entry through NETLINK_ROUTE.
/// This replaces the unavailable "ip neigh replace" shell feature without
/// requiring an extra utility; it touches one address on one named interface.
fn replace_neighbor_netlink(cfg: &Config, ip: Ipv4Addr, mac: &str) -> io::Result<()> {
    let interface = CString::new(cfg.management_interface.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid management interface name"))?;
    let interface_index = unsafe { if_nametoindex(interface.as_ptr()) };
    if interface_index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("management interface {} does not exist", cfg.management_interface),
        ));
    }

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket_file = unsafe { File::from_raw_fd(fd) };
    let port_id = std::process::id();
    let local = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: port_id,
        nl_groups: 0,
    };
    if unsafe {
        bind(
            socket_file.as_raw_fd(),
            &local as *const SockAddrNl as *const c_void,
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    let sequence = NETLINK_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let request = build_neighbor_message(ip, mac, interface_index, sequence, port_id)?;
    let kernel = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let sent = unsafe {
        sendto(
            socket_file.as_raw_fd(),
            request.as_ptr() as *const c_void,
            request.len(),
            0,
            &kernel as *const SockAddrNl as *const c_void,
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if sent != request.len() as isize {
        return Err(io::Error::last_os_error());
    }

    let mut response = [0u8; 4096];
    let received = unsafe {
        recv(
            socket_file.as_raw_fd(),
            response.as_mut_ptr() as *mut c_void,
            response.len(),
            0,
        )
    };
    if received < 20 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short rtnetlink neighbor ACK"));
    }
    let response = &response[..received as usize];
    let response_type = u16::from_ne_bytes([response[4], response[5]]);
    let response_sequence = u32::from_ne_bytes([response[8], response[9], response[10], response[11]]);
    if response_type != NLMSG_ERROR || response_sequence != sequence {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected rtnetlink response type={response_type} sequence={response_sequence}"),
        ));
    }
    let kernel_error = i32::from_ne_bytes([response[16], response[17], response[18], response[19]]);
    if kernel_error != 0 {
        return Err(io::Error::from_raw_os_error(-kernel_error));
    }
    Ok(())
}

fn arp_owner(cfg: &Config, ip: Ipv4Addr) -> io::Result<Option<String>> {
    let text = fs::read_to_string(&cfg.arp_table)?;
    Ok(parse_arp_owners(&text).remove(&ip))
}

fn inspect_ap_br0(ip: Ipv4Addr, cfg: &Config) -> io::Result<String> {
    let mut telnet = TelnetSession::connect(ip, cfg)?;
    telnet.login(cfg)?;
    telnet.enter_debug_shell(cfg.telnet_timeout)?;
    telnet.command("ifconfig br0", cfg.telnet_timeout)
}

fn parse_ifconfig_mac(output: &str) -> Option<String> {
    // BusyBox ifconfig commonly prints "HWaddr aa:bb:cc:dd:ee:ff";
    // delimit on non-MAC characters so trailing ANSI/punctuation/newlines
    // cannot become part of the candidate token.
    output
        .split(|ch: char| !ch.is_ascii_hexdigit() && ch != ':' && ch != '-')
        .find_map(normalize_mac)
}

fn ifconfig_contains_ipv4(output: &str, expected: Ipv4Addr) -> bool {
    output
        .split(|ch: char| !ch.is_ascii_digit() && ch != '.')
        .filter(|token| !token.is_empty())
        .any(|token| token.parse::<Ipv4Addr>().ok() == Some(expected))
}

fn verify_ap2_br0(ip: Ipv4Addr, expected_ip: Ipv4Addr, cfg: &Config) -> io::Result<String> {
    let output = inspect_ap_br0(ip, cfg)?;
    let expected_mac = AP_DEVICES[1].1;
    match parse_ifconfig_mac(&output) {
        Some(actual) if actual == expected_mac => {}
        Some(actual) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Telnet at {ip} reached MAC {actual}, not AP2 {expected_mac}"),
            ));
        }
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot verify AP2 hardware MAC from ifconfig br0 output: {}", output.trim()),
            ));
        }
    }
    if !ifconfig_contains_ipv4(&output, expected_ip) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("AP2 br0 read-back at {ip} does not show expected IPv4 {expected_ip}: {}", output.trim()),
        ));
    }
    Ok(output)
}

/// AP1 deliberately remains at the vendor factory address. It is the already
/// working AP and is never sent an interface-address command.
fn restore_ap1_neighbor(cfg: &Config) {
    if let Err(e) = replace_neighbor_netlink(cfg, Ipv4Addr::new(192, 168, 122, 1), AP_DEVICES[0].1) {
        log("WARN", &format!("could not restore AP1's factory-IP neighbor mapping through rtnetlink: {e}"));
    }
}

/// AP2 is addressed by MAC, not by trusting the shared .1 ARP row:
/// temporarily pin .1 to AP2, send the vendor-verified ifconfig operation in
/// debugshell, restore .1 to AP1, then verify AP2 on its unique address.
fn ensure_ap2_management_ip(
    cfg: &Config,
    target_ip: Ipv4Addr,
    current_ip: Ipv4Addr,
) -> io::Result<BootstrapResult> {
    let ap2_mac = AP_DEVICES[1].1;
    let ap1_mac = AP_DEVICES[0].1;
    let factory_ip = Ipv4Addr::new(192, 168, 122, 1);

    if let Some(owner) = arp_owner(cfg, target_ip)? {
        if owner != ap2_mac {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("reserved AP2 address {target_ip} is currently mapped to unexpected MAC {owner}"),
            ));
        }
    }

    // Use rtnetlink to select AP2 on a duplicate .1, and verify the
    // hardware MAC from the AP's own br0 output before any address change.
    if current_ip == target_ip {
        replace_neighbor_netlink(cfg, target_ip, ap2_mac)?;
        verify_ap2_br0(target_ip, target_ip, cfg)?;
        return Ok(BootstrapResult::AlreadyCorrect);
    }

    if let Some(owner) = arp_owner(cfg, current_ip)? {
        if current_ip == factory_ip {
            if owner != ap1_mac && owner != ap2_mac {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("factory address {factory_ip} is mapped to unexpected MAC {owner}"),
                ));
            }
        } else if owner != ap2_mac {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("AP2 current address {current_ip} is mapped to unexpected MAC {owner}"),
            ));
        }
    }

    let shared_factory_ip = current_ip == factory_ip;
    // A unique live address such as .110 already has a natural ARP mapping.
    // Only the duplicate factory .1 needs a temporary explicit MAC selection.
    if shared_factory_ip {
        replace_neighbor_netlink(cfg, current_ip, ap2_mac)?;
    }

    let assignment_result = (|| -> io::Result<()> {
        let mut telnet = TelnetSession::connect(current_ip, cfg)?;
        telnet.login(cfg)?;
        telnet.enter_debug_shell(cfg.telnet_timeout)?;
        let current = telnet.command("ifconfig br0", cfg.telnet_timeout)?;

        match parse_ifconfig_mac(&current) {
            Some(actual) if actual == ap2_mac => {}
            Some(actual) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing to change br0: Telnet reached {actual}, not AP2 {ap2_mac}"),
                ));
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("cannot verify AP2 MAC from ifconfig br0 output: {}", current.trim()),
                ));
            }
        }

        if ifconfig_contains_ipv4(&current, target_ip) {
            return Ok(());
        }
        if !ifconfig_contains_ipv4(&current, current_ip) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "AP2 was reached through {current_ip}, but br0 reports neither its current nor target address; refusing to overwrite it: {}",
                    current.trim()
                ),
            ));
        }

        let command = format!("ifconfig br0 {target_ip} up");
        log(
            "INFO",
            &format!("AP2 ({ap2_mac}): changing live br0 address from {current_ip} to {target_ip}"),
        );
        telnet.send_line(&command)?;
        Ok(())
    })();

    let restore_result = if shared_factory_ip {
        replace_neighbor_netlink(cfg, factory_ip, ap1_mac)
    } else {
        Ok(())
    };
    assignment_result?;
    restore_result?;

    replace_neighbor_netlink(cfg, target_ip, ap2_mac)?;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if tcp_port_open(target_ip, cfg.telnet_port, cfg.tcp_probe_timeout) {
            verify_ap2_br0(target_ip, target_ip, cfg)?;
            log("INFO", &format!("AP2 ({ap2_mac}) management IP verified at {target_ip}"));
            return Ok(BootstrapResult::SetAndVerified);
        }
        thread::sleep(Duration::from_millis(400));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("AP2 did not answer Telnet on {target_ip} with the expected br0 address"),
    ))
}

fn process_ap1(cfg: &Config, arp: &HashMap<String, Vec<Ipv4Addr>>, state: &mut ApState) {
    let label = AP_DEVICES[0].0;
    let mac = AP_DEVICES[0].1;
    let ips = candidate_ips(mac, arp);
    if ips.is_empty() {
        state.mark_port_closed(cfg.offline_failures);
        return;
    }
    let Some(ip) = ips.into_iter().find(|ip| tcp_port_open(*ip, cfg.telnet_port, cfg.tcp_probe_timeout)) else {
        state.mark_port_closed(cfg.offline_failures);
        return;
    };
    state.mark_port_open(ip);
    let now = Instant::now();
    if state.next_retry.map_or(false, |deadline| now < deadline)
        || (state.bootstrapped && state.next_runtime_check.map_or(false, |deadline| now < deadline))
    {
        return;
    }
    match ensure_runtime_acinfo(ip, cfg) {
        Ok(_) => {
            log("INFO", &format!("{label} ({mac}): AP1 address remains untouched; runtime acinfo verified"));
            state.bootstrapped = true;
            state.next_retry = None;
            state.next_runtime_check = Some(Instant::now() + cfg.runtime_check_interval);
        }
        Err(e) => {
            log("WARN", &format!("{label} ({mac}) runtime acinfo check failed: {e}"));
            state.next_retry = Some(Instant::now() + cfg.retry_delay);
            state.next_runtime_check = None;
        }
    }
}

fn process_ap2(
    cfg: &Config,
    target_ip: Ipv4Addr,
    arp: &HashMap<String, Vec<Ipv4Addr>>,
    state: &mut ApState,
) {
    let label = AP_DEVICES[1].0;
    let mac = AP_DEVICES[1].1;

    // ARP's exact MAC->IP mapping is the primary locator. FDB is optional
    // because the management path can be a standalone routed VLAN.
    let mut candidates = candidate_ips(mac, arp);
    candidates.sort_by_key(|ip| {
        if *ip == target_ip {
            0
        } else if *ip == Ipv4Addr::new(192, 168, 122, 1) {
            1
        } else {
            2
        }
    });
    let mut current_ip = candidates
        .into_iter()
        .find(|ip| tcp_port_open(*ip, cfg.telnet_port, cfg.tcp_probe_timeout));

    // If AP2 falls back to its duplicate factory address, it may be hidden
    // from /proc/net/arp because AP1 is the last MAC learned for .1. On startup
    // as well as after a Configure re-application, perform one rate-limited
    // probe of this single known address using AP2's exact MAC. This is not an
    // address sweep. The override is temporary; failed probes restore AP1.
    let factory_ip = Ipv4Addr::new(192, 168, 122, 1);
    let factory_probe_due = state.next_factory_probe.map_or(true, |deadline| Instant::now() >= deadline);
    if current_ip.is_none() && factory_probe_due {
        state.next_factory_probe = Some(Instant::now() + cfg.factory_probe_interval);
        match arp_owner(cfg, factory_ip) {
            Ok(owner) => {
                let allowed_owner = owner.as_deref().map_or(true, |value| {
                    value == AP_DEVICES[0].1 || value == AP_DEVICES[1].1
                });
                if allowed_owner {
                    match replace_neighbor_netlink(cfg, factory_ip, mac) {
                        Ok(()) if tcp_port_open(factory_ip, cfg.telnet_port, cfg.tcp_probe_timeout) => {
                            let mut probe_cfg = cfg.clone();
                            probe_cfg.telnet_timeout = Duration::from_secs(3);
                            probe_cfg.tcp_probe_timeout = Duration::from_millis(400);
                            match inspect_ap_br0(factory_ip, &probe_cfg) {
                                Ok(output) if parse_ifconfig_mac(&output).as_deref() == Some(mac)
                                    && ifconfig_contains_ipv4(&output, factory_ip) => {
                                    log("WARN", "AP2 found at shared factory .1 using exact-MAC RTNETLINK probe; moving it to the assigned address");
                                    current_ip = Some(factory_ip);
                                }
                                _ => restore_ap1_neighbor(cfg),
                            }
                        }
                        Ok(()) => restore_ap1_neighbor(cfg),
                        Err(e) => {
                            log("WARN", &format!("temporary AP2 factory-IP rtnetlink probe failed: {e}"));
                            restore_ap1_neighbor(cfg);
                        }
                    }
                } else if let Some(owner_mac) = owner {
                    log("WARN", &format!("refusing AP2 factory-IP probe because .1 maps to unexpected MAC {owner_mac}"));
                }
            }
            Err(e) => log("WARN", &format!("cannot inspect AP2 factory-IP owner: {e}")),
        }
    }

    let Some(current_ip) = current_ip else {
        state.mark_port_closed(cfg.offline_failures);
        return;
    };

    state.mark_port_open(current_ip);
    let now = Instant::now();
    if state.next_retry.map_or(false, |deadline| now < deadline) {
        return;
    }

    // Reconcile br0 independently from the slower volatile-OID check. The AP
    // was observed restoring .1 on Configure re-application without reboot;
    // the 3-second default avoids waiting for the 30-second acinfo timer.
    let address_due = current_ip != target_ip
        || state.next_address_check.map_or(true, |deadline| now >= deadline);
    if address_due {
        match ensure_ap2_management_ip(cfg, target_ip, current_ip) {
            Ok(ip_result) => {
                if current_ip != target_ip {
                    let description = match ip_result {
                        BootstrapResult::AlreadyCorrect => "already had target address in br0",
                        BootstrapResult::SetAndVerified => "management address restored and verified",
                    };
                    log("INFO", &format!("{label} ({mac}): {description} at {target_ip}"));
                }
                state.mark_port_open(target_ip);
                state.next_address_check = Some(Instant::now() + cfg.address_check_interval);
            }
            Err(e) => {
                log("WARN", &format!("{label} ({mac}) management-IP reconciliation failed: {e}; retrying after {}s", cfg.retry_delay.as_secs()));
                restore_ap1_neighbor(cfg);
                state.next_retry = Some(Instant::now() + cfg.retry_delay);
                state.next_address_check = None;
                return;
            }
        }
    }

    let runtime_due = !state.bootstrapped
        || state.next_runtime_check.map_or(true, |deadline| Instant::now() >= deadline);
    if runtime_due {
        match ensure_runtime_acinfo(target_ip, cfg) {
            Ok(_) => {
                log("INFO", &format!("{label} ({mac}): runtime OID 254 acinfo verified at {target_ip}"));
                state.bootstrapped = true;
                state.next_retry = None;
                state.next_runtime_check = Some(Instant::now() + cfg.runtime_check_interval);
            }
            Err(e) => {
                log("WARN", &format!("{label} ({mac}) runtime acinfo check failed: {e}"));
                state.next_retry = Some(Instant::now() + cfg.retry_delay);
                state.next_runtime_check = None;
            }
        }
    }
}

fn run(config_path: &Path) -> io::Result<()> {
    let cfg = Config::load(config_path)?;
    let targets = target_macs();
    let ap2_ip = load_or_allocate_ap2_ip(&cfg)?;
    let mut ap1_state = ApState::default();
    let mut ap2_state = ApState::default();

    log("INFO", "A200G dual-AP management monitor started; DHCP and CAPWAP AC are not modified");
    log("INFO", &format!("AP1 {} remains at factory management address 192.168.122.1", AP_DEVICES[0].1));
    log("INFO", &format!("AP2 {} is assigned persistent management address {ap2_ip}", AP_DEVICES[1].1));
    log("INFO", &format!("native rtnetlink neighbor interface: {}; AP interface: br0", cfg.management_interface));
    log("INFO", &format!("AP2 address reconciliation interval: {}s", cfg.address_check_interval.as_secs()));
    log("INFO", &format!("AP2 shared .1 MAC probe interval: {}s", cfg.factory_probe_interval.as_secs()));
    log("INFO", &format!("AP2 assignment pool: 192.168.122.{}-192.168.122.{}", cfg.management_ip_start, cfg.management_ip_end));
    log("INFO", &format!("AC runtime target remains cm set_val 254 acinfo \"{ACINFO_VALUE}\"; persistent AP OID 0 and cm save are disabled"));

    let mut last_snapshot_error: Option<Instant> = None;
    loop {
        match read_network_snapshot(&cfg, &targets) {
            Ok((_fdb, arp)) => {
                // AP1's .1 neighbor is restored only after a temporary
                // AP2 probe or migration; FDB is never a hard dependency.
                process_ap2(&cfg, ap2_ip, &arp, &mut ap2_state);
                process_ap1(&cfg, &arp, &mut ap1_state);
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
    fn only_the_two_user_confirmed_macs_are_watched() {
        let targets = target_macs();
        assert_eq!(targets.len(), 2);
        assert!(targets.contains("10:19:65:20:3d:4f"));
        assert!(targets.contains("10:19:65:1f:f1:b0"));
        assert!(!targets.contains("10:19:65:1f:f1:80"));
    }

    #[test]
    fn fdb_parser_requires_exact_mac_match() {
        let targets = target_macs();
        let text = "10:19:65:20:3d:4f dev lan1 master br-lan\n10:19:65:1f:f1:80 dev lan2 master br-lan\n10:19:65:1f:f1:b0 dev lan3 master br-lan\n";
        let found = parse_fdb_macs(text, &targets);
        assert_eq!(found.len(), 2);
        assert!(found.contains("10:19:65:20:3d:4f"));
        assert!(found.contains("10:19:65:1f:f1:b0"));
    }

    #[test]
    fn arp_parser_maps_only_target_macs_without_subnet_scanning() {
        let targets = target_macs();
        let text = "IP address HW type Flags HW address Mask Device\n192.168.122.11 0x1 0x2 10:19:65:20:3d:4f * br-lan\n192.168.122.12 0x1 0x2 10:19:65:1f:f1:b0 * br-lan\n192.168.122.13 0x1 0x2 aa:bb:cc:dd:ee:ff * br-lan\n192.168.122.14 0x1 0x0 10:19:65:20:3d:4f * br-lan\n";
        let arp = parse_arp_by_target_mac(text, &targets);
        assert_eq!(arp.len(), 2);
        assert_eq!(arp.get("10:19:65:20:3d:4f").unwrap(), &vec![Ipv4Addr::new(192, 168, 122, 11)]);
        assert_eq!(arp.get("10:19:65:1f:f1:b0").unwrap(), &vec![Ipv4Addr::new(192, 168, 122, 12)]);
    }

    #[test]
    fn arp_snapshot_finds_ap2_when_bridge_binary_is_missing() {
        let unique = format!(
            "a200g-ap-reconnectd-arp-only-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        let arp_path = dir.join("arp");
        fs::write(
            &arp_path,
            "IP address HW type Flags HW address Mask Device\n192.168.122.110 0x1 0x2 10:19:65:1f:f1:b0 * eth0.2\n",
        )
        .unwrap();

        let cfg = Config {
            bridge_bin: dir.join("bridge-does-not-exist"),
            arp_table: arp_path,
            ..Config::default()
        };
        let targets = target_macs();
        let (fdb, arp) = read_network_snapshot(&cfg, &targets).unwrap();

        assert!(fdb.is_empty());
        assert_eq!(
            candidate_ips(AP_DEVICES[1].1, &arp),
            vec![Ipv4Addr::new(192, 168, 122, 110)]
        );
        fs::remove_dir_all(dir).unwrap();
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

    #[test]
    fn ap2_management_ip_selection_is_randomized_but_excludes_reserved_and_used_ips() {
        let mut used = HashSet::new();
        used.insert(Ipv4Addr::new(192, 168, 122, 240));
        let ip = choose_management_ip(240, 242, &used, 0).unwrap();
        assert!(ip.octets()[3] >= 240 && ip.octets()[3] <= 242);
        assert_ne!(ip, Ipv4Addr::new(192, 168, 122, 240));
        assert_ne!(ip, Ipv4Addr::new(192, 168, 122, 1));
        assert_ne!(ip, Ipv4Addr::new(192, 168, 122, 2));
        assert_eq!(choose_management_ip(240, 240, &used, 0), None);
    }

    #[test]
    fn arp_owner_parser_keeps_mac_identity_and_ignores_incomplete_rows() {
        let text = "IP address HW type Flags HW address Mask Device\n192.168.122.1 0x1 0x6 10:19:65:20:3d:4f * eth0.2\n192.168.122.240 0x1 0x0 10:19:65:1f:f1:b0 * eth0.2\n";
        let owners = parse_arp_owners(text);
        assert_eq!(owners.get(&Ipv4Addr::new(192, 168, 122, 1)).map(String::as_str), Some(AP_DEVICES[0].1));
        assert!(!owners.contains_key(&Ipv4Addr::new(192, 168, 122, 240)));
    }

    #[test]
    fn config_parses_factory_probe_interval() {
        let path = std::env::temp_dir().join(format!(
            "a200g-ap-reconnectd-test-config-{}",
            std::process::id()
        ));
        fs::write(&path, "factory_probe_interval_seconds = 90\\n").unwrap();
        let cfg = Config::load(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(cfg.factory_probe_interval, Duration::from_secs(90));
    }

    #[test]
    fn rtnetlink_neighbor_message_has_expected_header_and_attributes() {
        let message = build_neighbor_message(
            Ipv4Addr::new(192, 168, 122, 245),
            "10:19:65:1f:f1:b0",
            7,
            0x1234,
            0x5678,
        ).unwrap();
        assert_eq!(u32::from_ne_bytes(message[0..4].try_into().unwrap()) as usize, message.len());
        assert_eq!(u16::from_ne_bytes(message[4..6].try_into().unwrap()), RTM_NEWNEIGH);
        assert_eq!(
            u16::from_ne_bytes(message[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(u32::from_ne_bytes(message[8..12].try_into().unwrap()), 0x1234);
        assert_eq!(message[16], 2);
        assert_eq!(i32::from_ne_bytes(message[20..24].try_into().unwrap()), 7);
        assert_eq!(u16::from_ne_bytes(message[24..26].try_into().unwrap()), NUD_PERMANENT);
        assert_eq!(u16::from_ne_bytes(message[28..30].try_into().unwrap()), 8);
        assert_eq!(&message[32..36], &[192, 168, 122, 245]);
        assert_eq!(u16::from_ne_bytes(message[36..38].try_into().unwrap()), 10);
        assert_eq!(u16::from_ne_bytes(message[38..40].try_into().unwrap()), NDA_LLADDR);
        assert_eq!(&message[40..46], &[0x10, 0x19, 0x65, 0x1f, 0xf1, 0xb0]);
    }

    #[test]
    fn parse_ifconfig_mac_accepts_busybox_hwaddr_output() {
        let output = "br0 Link encap:Ethernet HWaddr 10:19:65:1F:F1:B0\\ninet addr:192.168.122.245";
        assert_eq!(parse_ifconfig_mac(output).as_deref(), Some("10:19:65:1f:f1:b0"));
    }

    #[test]
    fn exact_ipv4_parser_does_not_match_short_address_as_prefix() {
        let output = "inet addr:192.168.122.110 Bcast:192.168.122.255";
        assert!(!ifconfig_contains_ipv4(output, Ipv4Addr::new(192, 168, 122, 1)));
        assert!(ifconfig_contains_ipv4(output, Ipv4Addr::new(192, 168, 122, 110)));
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
        let cfg = Config { telnet_port: port, ..Config::default() };
        let result = ensure_runtime_acinfo(Ipv4Addr::LOCALHOST, &cfg).unwrap();
        assert!(matches!(result, BootstrapResult::SetAndVerified));
        server.join().unwrap();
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
        let cfg = Config { telnet_port: port, ..Config::default() };
        let result = ensure_runtime_acinfo(Ipv4Addr::LOCALHOST, &cfg).unwrap();
        assert!(matches!(result, BootstrapResult::AlreadyCorrect));
        server.join().unwrap();
    }
}
