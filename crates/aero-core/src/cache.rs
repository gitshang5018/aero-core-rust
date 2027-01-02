//! Cache-file persistence (batch C).
//!
//! Compatibility contract with the Go sing-box `cache.db` (bbolt):
//! - The Go file is only ever opened read-only, exactly once: on the
//!   first start where our own sidecar (`<path>.aero.json`) does not
//!   exist yet, FakeIP mappings/metadata and saved remote rule-sets
//!   are imported from it. The original file is never written,
//!   truncated or locked, and the two cores must not run against the
//!   same cache concurrently (mappings would diverge).
//! - Our own state (FakeIP mappings + allocation pointer, remote
//!   rule-set content/etag/last-updated) lives in the sidecar JSON,
//!   written atomically: temp file in the same directory, fsync,
//!   rename, fsync directory. A FakeIP allocation persists mapping
//!   and pointer in that single write, so a crash cannot leave a
//!   mapping whose pointer was not advanced (or vice versa).
//! - `experimental.cache_file.enabled=false` (or absent) disables
//!   all of this, matching sing-box: remote rule-sets then fetch on
//!   every start and FakeIP is memory-only.
use crate::config::{BoxErr, Config};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct CacheOptions {
    pub enabled: bool,
    pub path: String,
    pub cache_id: Option<String>,
    pub store_fakeip: bool,
    /// experimental.cache_file.store_selected: persist selector
    /// choices across restarts (sing-box default false).
    pub store_selected: bool,
}

impl CacheOptions {
    pub fn from_config(cfg: &Config) -> CacheOptions {
        let v = cfg
            .experimental
            .as_ref()
            .and_then(|e| e.cache_file.as_ref());
        let get = |k: &str| v.and_then(|v| v.get(k));
        CacheOptions {
            enabled: get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
            path: get("path")
                .and_then(|x| x.as_str())
                .unwrap_or("cache.db")
                .to_string(),
            cache_id: get("cache_id").and_then(|x| x.as_str()).map(String::from),
            store_fakeip: get("store_fakeip")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            store_selected: get("store_selected")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FakeIpState {
    /// CIDR strings as configured when the state was saved; a range
    /// change invalidates the mappings (same as Go sing-box reset).
    pub inet4_range: Option<String>,
    pub inet6_range: Option<String>,
    /// Next address to hand out (allocation pointer).
    pub next4: Option<String>,
    pub next6: Option<String>,
    /// (domain, ip) pairs; a domain may appear twice (A + AAAA).
    pub mappings: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct SavedRuleSet {
    pub content: Vec<u8>,
    pub last_updated: i64,
    pub etag: String,
    pub url_hash: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SavedRuleSetJson {
    content_b64: String,
    last_updated: i64,
    #[serde(default)]
    etag: String,
    #[serde(default)]
    url_hash_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
    version: u32,
    #[serde(default)]
    imported_bbolt: bool,
    #[serde(default)]
    fakeip: Option<FakeIpState>,
    #[serde(default)]
    rule_sets: HashMap<String, SavedRuleSetJson>,
    /// selector tag -> selected member tag (store_selected).
    #[serde(default)]
    selected: HashMap<String, String>,
}

pub struct CacheStore {
    pub options: CacheOptions,
    sidecar: Option<PathBuf>,
    state: Mutex<State>,
    /// True when this open performed the one-time bbolt import.
    pub imported_now: bool,
}

impl CacheStore {
    pub fn open(cfg: &Config) -> Result<Arc<CacheStore>, BoxErr> {
        let options = CacheOptions::from_config(cfg);
        if !options.enabled {
            return Ok(Arc::new(CacheStore {
                options,
                sidecar: None,
                state: Mutex::new(State::default()),
                imported_now: false,
            }));
        }
        let sidecar = PathBuf::from(format!("{}.aero.json", options.path));
        let mut imported_now = false;
        let state = if sidecar.exists() {
            let text = std::fs::read_to_string(&sidecar)
                .map_err(|e| format!("cannot read cache sidecar {}: {e}", sidecar.display()))?;
            serde_json::from_str::<State>(&text)
                .map_err(|e| format!("cache sidecar {} corrupt: {e}", sidecar.display()))?
        } else if std::path::Path::new(&options.path).exists() {
            // One-time read-only import of the Go bbolt cache.db.
            match std::fs::read(&options.path) {
                Ok(data) => match import_bbolt(&data, options.cache_id.as_deref()) {
                    Ok(import) => {
                        imported_now = true;
                        let mut st = State {
                            version: 1,
                            imported_bbolt: true,
                            ..Default::default()
                        };
                        if options.store_fakeip {
                            st.fakeip = import.fakeip;
                        }
                        for (tag, saved) in import.rule_sets {
                            st.rule_sets.insert(tag, saved_to_json(&saved));
                        }
                        eprintln!(
                            "[aero-core] cache: imported Go cache.db {} (read-only, one-time): {} fakeip mapping(s), {} rule-set(s)",
                            options.path,
                            st.fakeip.as_ref().map(|f| f.mappings.len()).unwrap_or(0),
                            st.rule_sets.len()
                        );
                        st
                    }
                    Err(e) => {
                        // Tolerate a foreign/corrupt cache.db: start
                        // empty, never touch the file. No sidecar is
                        // written yet, so a later fixed file can still
                        // be imported.
                        eprintln!(
                            "[aero-core] cache: {} is not a readable bbolt cache ({e}); starting with empty cache, file left untouched",
                            options.path
                        );
                        State {
                            version: 1,
                            ..Default::default()
                        }
                    }
                },
                Err(e) => {
                    eprintln!("[aero-core] cache: cannot read {}: {e}", options.path);
                    State {
                        version: 1,
                        ..Default::default()
                    }
                }
            }
        } else {
            State {
                version: 1,
                ..Default::default()
            }
        };
        let store = Arc::new(CacheStore {
            options,
            sidecar: Some(sidecar),
            state: Mutex::new(state),
            imported_now,
        });
        if imported_now {
            if let Err(e) = store.persist() {
                eprintln!("[aero-core] cache: cannot write sidecar after import: {e}");
            }
        }
        Ok(store)
    }

    pub fn enabled(&self) -> bool {
        self.options.enabled
    }
    pub fn store_fakeip(&self) -> bool {
        self.options.enabled && self.options.store_fakeip
    }
    pub fn store_selected(&self) -> bool {
        self.options.enabled && self.options.store_selected
    }

    fn persist(&self) -> Result<(), BoxErr> {
        let Some(sidecar) = &self.sidecar else {
            return Ok(());
        };
        let text = {
            let state = self.state.lock().unwrap();
            serde_json::to_string(&*state)?
        };
        let tmp = PathBuf::from(format!("{}.tmp-{}", sidecar.display(), std::process::id()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("cache sidecar create {}: {e}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, sidecar)
            .map_err(|e| format!("cache sidecar rename to {}: {e}", sidecar.display()))?;
        #[cfg(unix)]
        if let Some(dir) = sidecar.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    pub fn rule_set(&self, tag: &str) -> Option<SavedRuleSet> {
        if !self.enabled() {
            return None;
        }
        let state = self.state.lock().unwrap();
        state.rule_sets.get(tag).and_then(|s| {
            Some(SavedRuleSet {
                content: b64_decode(&s.content_b64)?,
                last_updated: s.last_updated,
                etag: s.etag.clone(),
                url_hash: b64_decode(&s.url_hash_b64)?,
            })
        })
    }

    pub fn save_rule_set(&self, tag: &str, saved: &SavedRuleSet) -> Result<(), BoxErr> {
        if !self.enabled() {
            return Ok(());
        }
        {
            let mut state = self.state.lock().unwrap();
            state.version = 1;
            state.rule_sets.insert(tag.to_string(), saved_to_json(saved));
        }
        self.persist()
    }

    /// 304 Not Modified: only the timestamp (and url hash) move.
    pub fn touch_rule_set(&self, tag: &str, last_updated: i64, url_hash: &[u8]) {
        if !self.enabled() {
            return;
        }
        {
            let mut state = self.state.lock().unwrap();
            if let Some(s) = state.rule_sets.get_mut(tag) {
                s.last_updated = last_updated;
                s.url_hash_b64 = b64_encode(url_hash);
            } else {
                return;
            }
        }
        if let Err(e) = self.persist() {
            eprintln!("[aero-core] cache: touch rule-set {tag}: {e}");
        }
    }

    pub fn fakeip_state(&self) -> Option<FakeIpState> {
        if !self.store_fakeip() {
            return None;
        }
        self.state.lock().unwrap().fakeip.clone()
    }

    /// Mapping + pointer in one atomic sidecar write (the caller
    /// builds the full new state; see dns::FakeIp::snapshot).
    pub fn save_fakeip(&self, fakeip: FakeIpState) -> Result<(), BoxErr> {
        if !self.store_fakeip() {
            return Ok(());
        }
        {
            let mut state = self.state.lock().unwrap();
            state.version = 1;
            state.fakeip = Some(fakeip);
        }
        self.persist()
    }

    /// Saved selector choices (selector tag -> member tag). Empty
    /// unless cache_file.enabled && store_selected.
    pub fn load_selected(&self) -> HashMap<String, String> {
        if !self.store_selected() {
            return HashMap::new();
        }
        self.state.lock().unwrap().selected.clone()
    }

    /// Replace all saved selector choices in one atomic sidecar
    /// write (same persist path as FakeIP/rule-sets; other state
    /// in the sidecar is preserved).
    pub fn save_selected(&self, selected: &HashMap<String, String>) -> Result<(), BoxErr> {
        if !self.store_selected() {
            return Ok(());
        }
        {
            let mut state = self.state.lock().unwrap();
            state.version = 1;
            state.selected = selected.clone();
        }
        self.persist()
    }
}

fn saved_to_json(s: &SavedRuleSet) -> SavedRuleSetJson {
    SavedRuleSetJson {
        content_b64: b64_encode(&s.content),
        last_updated: s.last_updated,
        etag: s.etag.clone(),
        url_hash_b64: b64_encode(&s.url_hash),
    }
}

// ---------- base64 (standard, padded) ----------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut rev = [255u8; 256];
    for (i, c) in B64.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 || rev[*c as usize] == 255 {
                    return None;
                }
                vals[i] = rev[*c as usize] as u32;
            }
        }
        if pad > 2 {
            return None;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

// ---------- Go bbolt cache.db read-only import ----------
//
// Layout (sagernet/bbolt, little-endian hosts): page 0/1 are meta
// pages; meta carries pageSize, root bucket pgid and txid (pick the
// higher valid txid). Page header: id u64, flags u16 (branch 0x01,
// leaf 0x02, meta 0x04, freelist 0x10), count u16, overflow u32.
// Leaf element (16B): flags u32 (1 = bucket), pos u32 (offset from
// the element itself to the key), ksize u32, vsize u32. Branch
// element (16B): pos u32, ksize u32, pgid u64. A bucket value is
// {root pgid u64, sequence u64}; root=0 means an inline leaf page
// follows the bucket struct inside the value.
//
// sing-box buckets (experimental/cachefile): top-level
// "fakeip_address" (ip bytes -> domain, plus key "fakeip_metadata"),
// "fakeip_domain4"/"fakeip_domain6" (domain -> ip bytes) — these
// are NOT nested under cache_id. "rule_set" (tag -> SavedBinary) is
// nested under a bucket named "\0"+cache_id when cache_id is set.

pub struct BboltImport {
    pub fakeip: Option<FakeIpState>,
    pub rule_sets: HashMap<String, SavedRuleSet>,
}

const PAGE_BRANCH: u16 = 0x01;
const PAGE_LEAF: u16 = 0x02;
const PAGE_META: u16 = 0x04;
const BUCKET_LEAF_FLAG: u32 = 0x01;
const BBOLT_MAGIC: u32 = 0xED0C_DAED;

fn rd_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?))
}
fn rd_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}
fn rd_u64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

struct Bbolt<'a> {
    data: &'a [u8],
    page_size: usize,
}

impl<'a> Bbolt<'a> {
    fn open(data: &'a [u8]) -> Result<(Bbolt<'a>, u64), BoxErr> {
        // Meta pages are the first two pages; page size is unknown
        // until a meta is read, but meta 0 sits at offset 0 and its
        // pageSize field tells us where meta 1 starts.
        let mut best: Option<(u64, usize, u64)> = None; // (txid, page_size, root)
        let mut offsets = vec![0usize];
        for _ in 0..2 {
            let Some(&off) = offsets.last() else { break };
            if rd_u16(data, off + 8) != Some(PAGE_META) {
                break;
            }
            let m = off + 16;
            if rd_u32(data, m) != Some(BBOLT_MAGIC) {
                break;
            }
            let page_size = rd_u32(data, m + 8).unwrap_or(0) as usize;
            if page_size < 1024 || !page_size.is_power_of_two() {
                break;
            }
            let root = rd_u64(data, m + 16).unwrap_or(0);
            let txid = rd_u64(data, m + 48).unwrap_or(0);
            if best.map(|(t, _, _)| txid >= t).unwrap_or(true) {
                best = Some((txid, page_size, root));
            }
            if offsets.len() == 1 {
                offsets.push(page_size);
            } else {
                break;
            }
        }
        let (_, page_size, root) = best.ok_or("no valid bbolt meta page")?;
        if root == 0 || (root as usize).checked_mul(page_size).map(|o| o >= data.len()).unwrap_or(true) {
            return Err("bbolt root page out of range".into());
        }
        Ok((Bbolt { data, page_size }, root))
    }

    /// All (key, value, is_bucket) entries of the bucket rooted at pgid.
    fn bucket_entries(
        &self,
        pgid: u64,
        depth: usize,
        out: &mut Vec<(Vec<u8>, Vec<u8>, bool)>,
    ) -> Result<(), BoxErr> {
        if depth > 64 || out.len() > 2_000_000 {
            return Err("bbolt bucket too deep/large".into());
        }
        let off = (pgid as usize)
            .checked_mul(self.page_size)
            .filter(|o| *o + 16 <= self.data.len())
            .ok_or("bbolt page out of range")?;
        let flags = rd_u16(self.data, off + 8).ok_or("bbolt page header")?;
        let count = rd_u16(self.data, off + 10).ok_or("bbolt page header")? as usize;
        if flags & PAGE_BRANCH != 0 {
            for i in 0..count {
                let child = rd_u64(self.data, off + 16 + i * 16 + 8)
                    .ok_or("bbolt branch element")?;
                self.bucket_entries(child, depth + 1, out)?;
            }
            Ok(())
        } else if flags & PAGE_LEAF != 0 {
            self.leaf_entries(off, count, out)
        } else {
            Err(format!("bbolt page {pgid} flags {flags:#x} not branch/leaf").into())
        }
    }

    fn leaf_entries(
        &self,
        page_off: usize,
        count: usize,
        out: &mut Vec<(Vec<u8>, Vec<u8>, bool)>,
    ) -> Result<(), BoxErr> {
        for i in 0..count {
            let elem = page_off + 16 + i * 16;
            let eflags = rd_u32(self.data, elem).ok_or("bbolt leaf element")?;
            let pos = rd_u32(self.data, elem + 4).ok_or("bbolt leaf element")? as usize;
            let ksize = rd_u32(self.data, elem + 8).ok_or("bbolt leaf element")? as usize;
            let vsize = rd_u32(self.data, elem + 12).ok_or("bbolt leaf element")? as usize;
            let kstart = elem.checked_add(pos).ok_or("bbolt leaf pos")?;
            let key = self
                .data
                .get(kstart..kstart + ksize)
                .ok_or("bbolt leaf key out of range")?
                .to_vec();
            let value = self
                .data
                .get(kstart + ksize..kstart + ksize + vsize)
                .ok_or("bbolt leaf value out of range")?
                .to_vec();
            out.push((key, value, eflags & BUCKET_LEAF_FLAG != 0));
        }
        Ok(())
    }

    /// Entries of a named sub-bucket given its parent entry value.
    fn sub_bucket(&self, value: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>, bool)>, BoxErr> {
        let root = rd_u64(value, 0).ok_or("bbolt bucket value too short")?;
        let mut out = Vec::new();
        if root == 0 {
            // Inline bucket: a leaf page follows the 16-byte struct.
            let page = value.get(16..).ok_or("inline bucket truncated")?;
            if page.len() < 16 {
                return Ok(out);
            }
            let count = rd_u16(page, 10).unwrap_or(0) as usize;
            // Reuse leaf parsing against a synthetic view: element
            // pos is relative to the element, same as on disk.
            let view = Bbolt {
                data: page,
                page_size: self.page_size,
            };
            view.leaf_entries(0, count, &mut out)?;
            Ok(out)
        } else {
            self.bucket_entries(root, 0, &mut out)?;
            Ok(out)
        }
    }
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from([b[0], b[1], b[2], b[3]])),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

/// Go netip.Prefix.MarshalBinary: addr bytes + one bits byte;
/// invalid prefix marshals to empty.
fn prefix_from_bytes(b: &[u8]) -> Option<String> {
    if b.len() < 2 {
        return None;
    }
    let (addr, bits) = b.split_at(b.len() - 1);
    let ip = ip_from_bytes(addr)?;
    Some(format!("{ip}/{}", bits[0]))
}

/// adapter.FakeIPMetadata: 4 elements (inet4Range, inet6Range,
/// inet4Current, inet6Current), each u16be length + marshaled value.
/// Current is the reserved-window end in Go; our next pointer is
/// current+1 so imported mappings inside the window are not reused
/// before Go would have recycled them.
fn parse_fakeip_metadata(data: &[u8]) -> Option<(Option<String>, Option<String>, Option<IpAddr>, Option<IpAddr>)> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut off = 0usize;
    for _ in 0..4 {
        let len = u16::from_be_bytes(data.get(off..off + 2)?.try_into().ok()?) as usize;
        off += 2;
        parts.push(data.get(off..off + len)?);
        off += len;
    }
    Some((
        prefix_from_bytes(parts[0]),
        prefix_from_bytes(parts[1]),
        ip_from_bytes(parts[2]),
        ip_from_bytes(parts[3]),
    ))
}

fn next_after(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

/// adapter.SavedBinary v1/v2.
fn parse_saved_binary(data: &[u8]) -> Option<SavedRuleSet> {
    let version = *data.first()?;
    let mut off = 1usize;
    let read_uvarint = |off: &mut usize| -> Option<u64> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let b = *data.get(*off)?;
            *off += 1;
            value |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    };
    let content_len = read_uvarint(&mut off)? as usize;
    let content = data.get(off..off + content_len)?.to_vec();
    off += content_len;
    let last_updated = i64::from_be_bytes(data.get(off..off + 8)?.try_into().ok()?);
    off += 8;
    let etag_len = read_uvarint(&mut off)? as usize;
    let etag = String::from_utf8_lossy(data.get(off..off + etag_len)?).into_owned();
    off += etag_len;
    let url_hash = if version >= 2 {
        let hash_len = read_uvarint(&mut off)? as usize;
        data.get(off..off + hash_len)?.to_vec()
    } else {
        Vec::new()
    };
    Some(SavedRuleSet {
        content,
        last_updated,
        etag,
        url_hash,
    })
}

pub fn import_bbolt(data: &[u8], cache_id: Option<&str>) -> Result<BboltImport, BoxErr> {
    let (db, root) = Bbolt::open(data)?;
    let mut top = Vec::new();
    db.bucket_entries(root, 0, &mut top)?;

    let mut mappings: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::HashSet<(String, bool)> = std::collections::HashSet::new();
    let mut metadata = None;
    let mut rule_sets = HashMap::new();

    let find_bucket = |entries: &[(Vec<u8>, Vec<u8>, bool)], name: &[u8]| {
        entries
            .iter()
            .find(|(k, _, is_bucket)| *is_bucket && k == name)
            .map(|(_, v, _)| v.clone())
    };

    if let Some(value) = find_bucket(&top, b"fakeip_address") {
        for (key, value, is_bucket) in db.sub_bucket(&value)? {
            if is_bucket {
                continue;
            }
            if key == b"fakeip_metadata" {
                metadata = parse_fakeip_metadata(&value);
            } else if let Some(ip) = ip_from_bytes(&key) {
                let domain = String::from_utf8_lossy(&value).into_owned();
                if !domain.is_empty() && seen.insert((domain.clone(), ip.is_ipv6())) {
                    mappings.push((domain, ip.to_string()));
                }
            }
        }
    }
    for name in [&b"fakeip_domain4"[..], &b"fakeip_domain6"[..]] {
        if let Some(value) = find_bucket(&top, name) {
            for (key, value, is_bucket) in db.sub_bucket(&value)? {
                if is_bucket {
                    continue;
                }
                if let Some(ip) = ip_from_bytes(&value) {
                    let domain = String::from_utf8_lossy(&key).into_owned();
                    if !domain.is_empty() && seen.insert((domain.clone(), ip.is_ipv6())) {
                        mappings.push((domain, ip.to_string()));
                    }
                }
            }
        }
    }

    // rule_set lives under "\0"+cache_id when cache_id is set.
    let rule_set_entries = match cache_id {
        Some(id) if !id.is_empty() => {
            let mut bucket_name = vec![0u8];
            bucket_name.extend_from_slice(id.as_bytes());
            match find_bucket(&top, &bucket_name) {
                Some(value) => {
                    let nested = db.sub_bucket(&value)?;
                    match find_bucket(&nested, b"rule_set") {
                        Some(v) => db.sub_bucket(&v)?,
                        None => Vec::new(),
                    }
                }
                None => Vec::new(),
            }
        }
        _ => match find_bucket(&top, b"rule_set") {
            Some(v) => db.sub_bucket(&v)?,
            None => Vec::new(),
        },
    };
    for (key, value, is_bucket) in rule_set_entries {
        if is_bucket {
            continue;
        }
        if let Some(saved) = parse_saved_binary(&value) {
            rule_sets.insert(String::from_utf8_lossy(&key).into_owned(), saved);
        }
    }

    let fakeip = if mappings.is_empty() && metadata.is_none() {
        None
    } else {
        let (r4, r6, cur4, cur6) = metadata.unwrap_or((None, None, None, None));
        // Without metadata, resume after the highest imported address.
        let max_of = |v6: bool| {
            mappings
                .iter()
                .filter_map(|(_, ip)| ip.parse::<IpAddr>().ok())
                .filter(|ip| ip.is_ipv6() == v6)
                .max()
        };
        Some(FakeIpState {
            inet4_range: r4,
            inet6_range: r6,
            next4: cur4.or_else(|| max_of(false)).map(|ip| next_after(ip).to_string()),
            next6: cur6.or_else(|| max_of(true)).map(|ip| next_after(ip).to_string()),
            mappings,
        })
    };
    Ok(BboltImport { fakeip, rule_sets })
}

#[cfg(test)]
pub mod test_fixture {
    //! Minimal bbolt writer for import tests (leaf pages only).
    pub const PAGE_SIZE: usize = 4096;

    pub fn leaf_page(entries: &[(Vec<u8>, Vec<u8>, u32)]) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        page[8..10].copy_from_slice(&super::PAGE_LEAF.to_le_bytes());
        page[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut data_off = 16 + entries.len() * 16;
        for (i, (key, value, flags)) in entries.iter().enumerate() {
            let elem = 16 + i * 16;
            page[elem..elem + 4].copy_from_slice(&flags.to_le_bytes());
            page[elem + 4..elem + 8]
                .copy_from_slice(&((data_off - elem) as u32).to_le_bytes());
            page[elem + 8..elem + 12].copy_from_slice(&(key.len() as u32).to_le_bytes());
            page[elem + 12..elem + 16].copy_from_slice(&(value.len() as u32).to_le_bytes());
            page[data_off..data_off + key.len()].copy_from_slice(key);
            data_off += key.len();
            page[data_off..data_off + value.len()].copy_from_slice(value);
            data_off += value.len();
        }
        page
    }

    pub fn meta_page(txid: u64, root: u64) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        page[8..10].copy_from_slice(&super::PAGE_META.to_le_bytes());
        let m = 16;
        page[m..m + 4].copy_from_slice(&super::BBOLT_MAGIC.to_le_bytes());
        page[m + 4..m + 8].copy_from_slice(&2u32.to_le_bytes());
        page[m + 8..m + 12].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
        page[m + 16..m + 24].copy_from_slice(&root.to_le_bytes());
        page[m + 32..m + 40].copy_from_slice(&0u64.to_le_bytes()); // freelist
        page[m + 40..m + 48].copy_from_slice(&100u64.to_le_bytes()); // pgid
        page[m + 48..m + 56].copy_from_slice(&txid.to_le_bytes());
        page
    }

    pub fn bucket_value(root: u64) -> Vec<u8> {
        let mut v = root.to_le_bytes().to_vec();
        v.extend_from_slice(&0u64.to_le_bytes());
        v
    }

    pub fn fakeip_metadata() -> Vec<u8> {
        // inet4 198.18.0.0/15, inet6 invalid, current4 198.18.0.10, current6 invalid
        let parts: Vec<Vec<u8>> = vec![
            vec![198, 18, 0, 0, 15],
            vec![],
            vec![198, 18, 0, 10],
            vec![],
        ];
        let mut out = Vec::new();
        for p in parts {
            out.extend_from_slice(&(p.len() as u16).to_be_bytes());
            out.extend_from_slice(&p);
        }
        out
    }

    pub fn saved_binary(content: &[u8], last_updated: i64, etag: &str, hash: &[u8]) -> Vec<u8> {
        let mut out = vec![2u8];
        let mut uvarint = |out: &mut Vec<u8>, mut n: u64| {
            loop {
                let b = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    out.push(b);
                    break;
                }
                out.push(b | 0x80);
            }
        };
        uvarint(&mut out, content.len() as u64);
        out.extend_from_slice(content);
        out.extend_from_slice(&last_updated.to_be_bytes());
        uvarint(&mut out, etag.len() as u64);
        out.extend_from_slice(etag.as_bytes());
        uvarint(&mut out, hash.len() as u64);
        out.extend_from_slice(hash);
        out
    }

    /// cache.db with fakeip mappings + one saved rule-set.
    pub fn build_cache_db() -> Vec<u8> {
        let mut pages: Vec<Vec<u8>> = Vec::new();
        pages.push(meta_page(1, 2));
        pages.push(meta_page(2, 2));
        // page 2: root bucket
        pages.push(leaf_page(&[
            (b"fakeip_address".to_vec(), bucket_value(3), 1),
            (b"fakeip_domain4".to_vec(), bucket_value(4), 1),
            (b"fakeip_domain6".to_vec(), bucket_value(5), 1),
            (b"rule_set".to_vec(), bucket_value(6), 1),
        ]));
        // page 3: fakeip_address
        pages.push(leaf_page(&[
            (vec![198, 18, 0, 2], b"example.com".to_vec(), 0),
            (vec![198, 18, 0, 3], b"other.org".to_vec(), 0),
            (b"fakeip_metadata".to_vec(), fakeip_metadata(), 0),
        ]));
        // page 4: fakeip_domain4
        pages.push(leaf_page(&[
            (b"example.com".to_vec(), vec![198, 18, 0, 2], 0),
            (b"other.org".to_vec(), vec![198, 18, 0, 3], 0),
        ]));
        // page 5: fakeip_domain6 (empty)
        pages.push(leaf_page(&[]));
        // page 6: rule_set
        pages.push(leaf_page(&[(
            b"geosite-cn".to_vec(),
            saved_binary(b"SRS-fake-content", 1_700_000_000, "\"etag1\"", &[7u8; 32]),
            0,
        )]));
        pages.concat()
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::*;
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0u8, 255, 128, 7][..]] {
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
        assert!(b64_decode("!!").is_none());
    }

    #[test]
    fn import_bbolt_fakeip_and_ruleset() {
        let data = build_cache_db();
        let import = import_bbolt(&data, None).unwrap();
        let fake = import.fakeip.unwrap();
        assert_eq!(fake.inet4_range.as_deref(), Some("198.18.0.0/15"));
        assert_eq!(fake.next4.as_deref(), Some("198.18.0.11")); // reserved end + 1
        assert!(fake
            .mappings
            .contains(&("example.com".to_string(), "198.18.0.2".to_string())));
        assert_eq!(fake.mappings.len(), 2);
        let saved = import.rule_sets.get("geosite-cn").unwrap();
        assert_eq!(saved.content, b"SRS-fake-content");
        assert_eq!(saved.last_updated, 1_700_000_000);
        assert_eq!(saved.etag, "\"etag1\"");
        assert_eq!(saved.url_hash, vec![7u8; 32]);
    }

    #[test]
    fn import_rejects_garbage() {
        assert!(import_bbolt(b"not a database at all", None).is_err());
        assert!(import_bbolt(&[], None).is_err());
    }

    fn temp_cfg(dir: &std::path::Path, store_fakeip: bool) -> Config {
        let path = dir.join("cache.db");
        Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "experimental":{{"cache_file":{{"enabled":true,"path":"{}","store_fakeip":{store_fakeip}}}}}}}"#,
            path.display()
        ))
        .unwrap()
    }

    #[test]
    fn one_time_import_leaves_original_untouched() {
        let dir = std::env::temp_dir().join(format!("aero-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("cache.db");
        let original = build_cache_db();
        std::fs::write(&db_path, &original).unwrap();

        let cfg = temp_cfg(&dir, true);
        let store = CacheStore::open(&cfg).unwrap();
        assert!(store.imported_now);
        assert_eq!(std::fs::read(&db_path).unwrap(), original, "original cache.db must not change");
        assert!(dir.join("cache.db.aero.json").exists());
        assert_eq!(store.fakeip_state().unwrap().mappings.len(), 2);
        assert!(store.rule_set("geosite-cn").is_some());

        // Mutate the Go file afterwards: second open must use the
        // sidecar (one-time import), not re-read bbolt.
        std::fs::write(&db_path, b"garbage now").unwrap();
        let store2 = CacheStore::open(&cfg).unwrap();
        assert!(!store2.imported_now);
        assert_eq!(store2.fakeip_state().unwrap().mappings.len(), 2);
        assert_eq!(std::fs::read(&db_path).unwrap(), b"garbage now");

        // save_fakeip persists across reopen (mapping + pointer).
        let mut st = store2.fakeip_state().unwrap();
        st.mappings.push(("new.example".into(), "198.18.0.11".into()));
        st.next4 = Some("198.18.0.12".into());
        store2.save_fakeip(st).unwrap();
        let store3 = CacheStore::open(&cfg).unwrap();
        let st3 = store3.fakeip_state().unwrap();
        assert_eq!(st3.mappings.len(), 3);
        assert_eq!(st3.next4.as_deref(), Some("198.18.0.12"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_selected_roundtrip_and_default_off() {
        let dir = std::env::temp_dir().join(format!("aero-cache-selected-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let cfg_with = |store_selected: &str| {
            Config::parse(&format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                    "experimental":{{"cache_file":{{"enabled":true,"path":"{}"{store_selected}}}}}}}"#,
                path.display()
            ))
            .unwrap()
        };
        // default false (sing-box): save is a noop, load empty
        let store = CacheStore::open(&cfg_with("")).unwrap();
        assert!(!store.store_selected());
        let mut selected = HashMap::new();
        selected.insert("proxy".to_string(), "HK2".to_string());
        store.save_selected(&selected).unwrap();
        assert!(store.load_selected().is_empty());

        // enabled: persists across reopen, other state untouched
        let cfg = cfg_with(r#","store_selected":true"#);
        let store = CacheStore::open(&cfg).unwrap();
        assert!(store.store_selected());
        store
            .save_rule_set(
                "geosite-cn",
                &SavedRuleSet {
                    content: b"SRS".to_vec(),
                    last_updated: 1,
                    etag: String::new(),
                    url_hash: Vec::new(),
                },
            )
            .unwrap();
        store.save_selected(&selected).unwrap();
        let store2 = CacheStore::open(&cfg).unwrap();
        assert_eq!(store2.load_selected(), selected);
        assert!(store2.rule_set("geosite-cn").is_some());
        // replacing with an empty map clears saved choices
        store2.save_selected(&HashMap::new()).unwrap();
        assert!(CacheStore::open(&cfg).unwrap().load_selected().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_cache_is_noop() {
        let cfg = Config::parse(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let store = CacheStore::open(&cfg).unwrap();
        assert!(!store.enabled());
        assert!(store.fakeip_state().is_none());
        assert!(store.rule_set("x").is_none());
    }
}
