//! Binary .srs rule-set reader (sing-box format): "SRS" magic, version
//! byte, zlib stream of uvarint rule count + headless rules. Domain
//! items carry a succinct trie over reversed domains; we decode it to
//! exact/suffix hash sets. IP items carry address ranges.
use crate::config::BoxErr;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Default, Clone)]
pub struct HeadlessRule {
    pub invert: bool,
    pub logical: Option<(bool, Vec<HeadlessRule>)>, // (is_and, rules)
    pub query_type: Vec<u16>,
    pub network: Vec<String>,
    pub domain_exact: HashSet<String>,
    pub domain_suffix_root: HashSet<String>, // matches root + subdomains
    pub domain_suffix_sub: HashSet<String>,  // matches subdomains only
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    pub source_ip_ranges: Vec<(IpAddr, IpAddr)>,
    pub ip_ranges: Vec<(IpAddr, IpAddr)>,
    pub source_port: Vec<u16>,
    pub source_port_range: Vec<String>,
    pub port: Vec<u16>,
    pub port_range: Vec<String>,
    pub unsupported: bool,
}

#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub rules: Vec<HeadlessRule>,
}

pub struct MatchCtx<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub port: Option<u16>,
    pub network: Option<&'a str>,
    pub query_type: Option<u16>,
}

impl RuleSet {
    pub fn load(path: &str) -> Result<RuleSet, BoxErr> {
        let data = std::fs::read(path)
            .map_err(|e| format!("cannot read rule-set {path}: {e}"))?;
        Self::parse(&data).map_err(|e| format!("rule-set {path}: {e}").into())
    }

    pub fn parse(data: &[u8]) -> Result<RuleSet, BoxErr> {
        if data.len() < 4 || &data[..3] != b"SRS" {
            return Err("invalid sing-box rule-set file (bad magic)".into());
        }
        let version = data[3];
        if version > 5 {
            return Err(format!("unsupported rule-set version {version}").into());
        }
        let mut decoder = flate2::read::ZlibDecoder::new(&data[4..]);
        let mut raw = Vec::new();
        // Cap decompressed size: a small remote .srs must not expand
        // unboundedly (zip bomb). 256 MiB is far above real rule-sets.
        use std::io::Read as _;
        decoder
            .by_ref()
            .take(256 * 1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("zlib decompress: {e}"))?;
        if raw.len() > 256 * 1024 * 1024 {
            return Err("rule-set decompressed size too large".into());
        }
        let mut r = Reader { buf: &raw, pos: 0 };
        let count = r.uvarint()?;
        if count > (raw.len() - r.pos) as u64 {
            return Err("rule-set rule count exceeds input size".into());
        }
        let mut rules = Vec::new();
        for i in 0..count {
            rules.push(
                read_rule(&mut r, 0).map_err(|e| format!("read rule[{i}]: {e}"))?,
            );
        }
        Ok(RuleSet { rules })
    }

    pub fn matches(&self, ctx: &MatchCtx) -> bool {
        self.rules.iter().any(|r| rule_matches(r, ctx))
    }
}

fn rule_matches(rule: &HeadlessRule, ctx: &MatchCtx) -> bool {
    let matched = if let Some((is_and, subs)) = &rule.logical {
        if subs.is_empty() {
            false
        } else if *is_and {
            subs.iter().all(|r| rule_matches(r, ctx))
        } else {
            subs.iter().any(|r| rule_matches(r, ctx))
        }
    } else {
        default_matches(rule, ctx)
    };
    matched != rule.invert
}

fn default_matches(rule: &HeadlessRule, ctx: &MatchCtx) -> bool {
    if rule.unsupported {
        return false;
    }
    let mut has = false;
    if !rule.query_type.is_empty() {
        has = true;
        match ctx.query_type {
            Some(q) if rule.query_type.contains(&q) => {}
            _ => return false,
        }
    }
    if !rule.network.is_empty() {
        has = true;
        match ctx.network {
            Some(n) if rule.network.iter().any(|x| x == n) => {}
            _ => return false,
        }
    }
    if !rule.domain_exact.is_empty()
        || !rule.domain_suffix_root.is_empty()
        || !rule.domain_suffix_sub.is_empty()
    {
        has = true;
        let Some(domain) = ctx.domain else { return false };
        if !domain_matches(rule, domain) {
            return false;
        }
    }
    if !rule.domain_keyword.is_empty() {
        has = true;
        let Some(domain) = ctx.domain else { return false };
        let d = domain.to_ascii_lowercase();
        if !rule
            .domain_keyword
            .iter()
            .any(|k| d.contains(&k.to_ascii_lowercase()))
        {
            return false;
        }
    }
    if !rule.domain_regex.is_empty() {
        has = true;
        let Some(domain) = ctx.domain else { return false };
        if !rule
            .domain_regex
            .iter()
            .any(|p| crate::router::regex_match(p, domain))
        {
            return false;
        }
    }
    if !rule.ip_ranges.is_empty() {
        has = true;
        match ctx.ip {
            Some(ip) if ip_in_ranges(&rule.ip_ranges, ip) => {}
            _ => return false,
        }
    }
    if !rule.source_ip_ranges.is_empty() {
        has = true;
        match ctx.source_ip {
            Some(ip) if ip_in_ranges(&rule.source_ip_ranges, ip) => {}
            _ => return false,
        }
    }
    if !rule.port.is_empty() || !rule.port_range.is_empty() {
        has = true;
        match ctx.port {
            Some(p) if port_matches(&rule.port, &rule.port_range, p) => {}
            _ => return false,
        }
    }
    if !rule.source_port.is_empty() || !rule.source_port_range.is_empty() {
        has = true;
        match ctx.source_port {
            Some(p) if port_matches(&rule.source_port, &rule.source_port_range, p) => {}
            _ => return false,
        }
    }
    has
}

pub fn domain_matches(rule: &HeadlessRule, domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    if rule.domain_exact.contains(&d) || rule.domain_suffix_root.contains(&d) {
        return true;
    }
    // walk parent suffixes: a.b.example.com -> b.example.com, example.com, com
    let mut rest = d.as_str();
    while let Some(idx) = rest.find('.') {
        rest = &rest[idx + 1..];
        if rule.domain_suffix_root.contains(rest) || rule.domain_suffix_sub.contains(rest) {
            return true;
        }
    }
    false
}

pub fn ip_in_ranges(ranges: &[(IpAddr, IpAddr)], ip: IpAddr) -> bool {
    ranges.iter().any(|(from, to)| match (from, to, ip) {
        (IpAddr::V4(f), IpAddr::V4(t), IpAddr::V4(i)) => {
            u32::from(*f) <= u32::from(i) && u32::from(i) <= u32::from(*t)
        }
        (IpAddr::V6(f), IpAddr::V6(t), IpAddr::V6(i)) => {
            u128::from(*f) <= u128::from(i) && u128::from(i) <= u128::from(*t)
        }
        _ => false,
    })
}

pub fn port_matches(ports: &[u16], ranges: &[String], port: u16) -> bool {
    if ports.contains(&port) {
        return true;
    }
    ranges.iter().any(|r| {
        let mut it = r.split(':');
        let lo: u16 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let hi: u16 = it.next().and_then(|s| s.parse().ok()).unwrap_or(65535);
        lo <= port && port <= hi
    })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, BoxErr> {
        let b = *self.buf.get(self.pos).ok_or("unexpected eof")?;
        self.pos += 1;
        Ok(b)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], BoxErr> {
        let end = self.pos.checked_add(n).ok_or("unexpected eof")?;
        if end > self.buf.len() {
            return Err("unexpected eof".into());
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn uvarint(&mut self) -> Result<u64, BoxErr> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                // 10th byte may only carry bit 63, no continuation.
                return Err("uvarint overflow".into());
            }
            value |= ((b & 0x7f) as u64) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("uvarint overflow".into())
    }
    fn string_list(&mut self) -> Result<Vec<String>, BoxErr> {
        let n = self.uvarint()?;
        if n > self.remaining() as u64 {
            return Err("string list count exceeds input size".into());
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let len = usize::try_from(self.uvarint()?).map_err(|_| "string too long")?;
            out.push(String::from_utf8_lossy(self.bytes(len)?).into_owned());
        }
        Ok(out)
    }
    fn u16_list(&mut self) -> Result<Vec<u16>, BoxErr> {
        let n = self.uvarint()?;
        if n > (self.remaining() / 2) as u64 {
            return Err("u16 list count exceeds input size".into());
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let b = self.bytes(2)?;
            out.push(u16::from_be_bytes([b[0], b[1]]));
        }
        Ok(out)
    }
    fn u64_list(&mut self) -> Result<Vec<u64>, BoxErr> {
        let n = self.uvarint()?;
        if n > (self.remaining() / 8) as u64 {
            return Err("u64 list count exceeds input size".into());
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let b = self.bytes(8)?;
            out.push(u64::from_be_bytes(b.try_into().unwrap()));
        }
        Ok(out)
    }
    fn byte_list(&mut self) -> Result<Vec<u8>, BoxErr> {
        let n = usize::try_from(self.uvarint()?).map_err(|_| "byte list too long")?;
        Ok(self.bytes(n)?.to_vec())
    }
}

fn read_rule(r: &mut Reader, depth: usize) -> Result<HeadlessRule, BoxErr> {
    if depth > 100 {
        return Err("logical rule nested too deep".into());
    }
    match r.byte()? {
        0 => read_default_rule(r),
        1 => {
            let mode = r.byte()?;
            let is_and = match mode {
                0 => true,
                1 => false,
                other => return Err(format!("unknown logical mode {other}").into()),
            };
            let n = r.uvarint()?;
            if n > r.remaining() as u64 {
                return Err("logical rule count exceeds input size".into());
            }
            let mut subs = Vec::new();
            for _ in 0..n {
                subs.push(read_rule(r, depth + 1)?);
            }
            let invert = r.byte()? != 0;
            Ok(HeadlessRule {
                invert,
                logical: Some((is_and, subs)),
                ..Default::default()
            })
        }
        other => Err(format!("unknown rule type {other}").into()),
    }
}

fn read_ip_set(r: &mut Reader) -> Result<Vec<(IpAddr, IpAddr)>, BoxErr> {
    let version = r.byte()?;
    if version != 1 {
        return Err(format!("unsupported ip set version {version}").into());
    }
    let len = u64::from_be_bytes(r.bytes(8)?.try_into().unwrap());
    if len > (r.remaining() / 2) as u64 {
        return Err("ip set count exceeds input size".into());
    }
    let mut out = Vec::new();
    for _ in 0..len {
        let from = read_ip_addr(r)?;
        let to = read_ip_addr(r)?;
        out.push((from, to));
    }
    Ok(out)
}

fn read_ip_addr(r: &mut Reader) -> Result<IpAddr, BoxErr> {
    let len = usize::try_from(r.uvarint()?).map_err(|_| "bad ip addr length")?;
    match len {
        4 => {
            let b = r.bytes(4)?;
            Ok(IpAddr::from([b[0], b[1], b[2], b[3]]))
        }
        16 => {
            let b = r.bytes(16)?;
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Ok(IpAddr::from(a))
        }
        other => Err(format!("bad ip addr length {other}").into()),
    }
}

/// Decode succinct domain trie into exact/suffix sets.
/// Keys are reversed domains; a leading '\r' marks subdomain-only
/// suffix (".example.com"), '\n' marks root suffix ("example.com"
/// matching itself and subdomains), otherwise exact domain.
fn read_domain_matcher(r: &mut Reader, rule: &mut HeadlessRule) -> Result<(), BoxErr> {
    let _version = r.byte()?;
    let leaves = r.u64_list()?;
    let bitmap = r.u64_list()?;
    let labels = r.byte_list()?;
    let bit = |bm: &[u64], i: usize| -> bool {
        bm.get(i >> 6).map(|w| w & (1u64 << (i & 63)) != 0).unwrap_or(false)
    };
    // BFS reconstruction: nodes in order, each node's edge segment in
    // the bitmap ends with a 1 bit; label index = bitmap index - node id.
    let mut paths: Vec<Vec<u8>> = vec![Vec::new()];
    let mut bm_idx = 0usize;
    let mut node_id = 0usize;
    while node_id < paths.len() {
        loop {
            if bm_idx >= bitmap.len() * 64 {
                return Err("malformed domain matcher (bitmap overrun)".into());
            }
            if bit(&bitmap, bm_idx) {
                bm_idx += 1;
                break;
            }
            let label = *labels
                .get(bm_idx - node_id)
                .ok_or("malformed domain matcher (label overrun)")?;
            let mut child = paths[node_id].clone();
            child.push(label);
            paths.push(child);
            bm_idx += 1;
            if paths.len() > 4_000_000 {
                return Err("domain matcher too large".into());
            }
        }
        node_id += 1;
    }
    for (id, path) in paths.iter().enumerate() {
        if !bit(&leaves, id) || path.is_empty() {
            continue;
        }
        let reversed: Vec<u8> = path.iter().rev().copied().collect();
        let key = String::from_utf8_lossy(&reversed).into_owned();
        let mut chars = key.chars();
        match chars.next() {
            Some('\r') => {
                let rest = chars.as_str().trim_start_matches('.');
                if !rest.is_empty() {
                    rule.domain_suffix_sub.insert(rest.to_ascii_lowercase());
                }
            }
            Some('\n') => {
                let rest = chars.as_str();
                if !rest.is_empty() {
                    rule.domain_suffix_root.insert(rest.to_ascii_lowercase());
                }
            }
            _ => {
                rule.domain_exact.insert(key.to_ascii_lowercase());
            }
        }
    }
    Ok(())
}

fn skip_prefix(r: &mut Reader) -> Result<(), BoxErr> {
    // prefix: addr len uvarint + addr + bits byte (varbin prefix encoding)
    let len = r.uvarint()? as usize;
    r.bytes(len)?;
    r.byte()?;
    Ok(())
}

fn read_default_rule(r: &mut Reader) -> Result<HeadlessRule, BoxErr> {
    let mut rule = HeadlessRule::default();
    loop {
        let item = r.byte()?;
        match item {
            0 => rule.query_type = r.u16_list()?,
            1 => rule.network = r.string_list()?,
            2 => read_domain_matcher(r, &mut rule)?,
            3 => rule.domain_keyword = r.string_list()?,
            4 => rule.domain_regex = r.string_list()?,
            5 => rule.source_ip_ranges = read_ip_set(r)?,
            6 => rule.ip_ranges = read_ip_set(r)?,
            7 => rule.source_port = r.u16_list()?,
            8 => rule.source_port_range = r.string_list()?,
            9 => rule.port = r.u16_list()?,
            10 => rule.port_range = r.string_list()?,
            11 | 12 | 13 | 17 | 23 => {
                // process/package name etc: parse but never match here
                let _ = r.string_list()?;
                rule.unsupported = true;
            }
            14 | 15 => {
                let _ = r.string_list()?;
                rule.unsupported = true;
            }
            16 => {
                // adguard matcher: version byte + succinct set; reuse
                // domain decoding into a scratch rule, mark unsupported
                // semantics approximated as suffix matching.
                let mut scratch = HeadlessRule::default();
                read_domain_matcher(r, &mut scratch)?;
                rule.domain_exact.extend(scratch.domain_exact);
                rule.domain_suffix_root.extend(scratch.domain_suffix_root);
                rule.domain_suffix_sub.extend(scratch.domain_suffix_sub);
            }
            18 => {
                let n = r.uvarint()?;
                r.bytes(n as usize)?;
                rule.unsupported = true;
            }
            19 | 20 => {
                rule.unsupported = true;
            }
            21 => {
                let size = r.uvarint()?;
                for _ in 0..size {
                    r.byte()?;
                    let n = r.uvarint()?;
                    for _ in 0..n {
                        skip_prefix(r)?;
                    }
                }
                rule.unsupported = true;
            }
            22 => {
                let n = r.uvarint()?;
                for _ in 0..n {
                    skip_prefix(r)?;
                }
                rule.unsupported = true;
            }
            0xFF => {
                rule.invert = r.byte()? != 0;
                return Ok(rule);
            }
            other => return Err(format!("unknown rule item type {other}").into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn build_srs(rules_raw: &[u8], count: u64) -> Vec<u8> {
        let mut payload = vec![count as u8];
        payload.extend_from_slice(rules_raw);
        let mut out = b"SRS".to_vec();
        out.push(3);
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        out.extend_from_slice(&enc.finish().unwrap());
        out
    }

    #[test]
    fn ip_set_rule() {
        // default rule: item 6 ip_cidr, version 1, 1 range 1.2.3.0-1.2.3.255, final invert=0
        let mut raw = vec![0u8, 6, 1];
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.push(4);
        raw.extend_from_slice(&[1, 2, 3, 0]);
        raw.push(4);
        raw.extend_from_slice(&[1, 2, 3, 255]);
        raw.push(0xFF);
        raw.push(0);
        let rs = RuleSet::parse(&build_srs(&raw, 1)).unwrap();
        let ctx = |ip: &str| MatchCtx {
            domain: None,
            ip: ip.parse().ok(),
            source_ip: None,
            source_port: None,
            port: None,
            network: None,
            query_type: None,
        };
        assert!(rs.matches(&ctx("1.2.3.4")));
        assert!(!rs.matches(&ctx("1.2.4.4")));
    }

    fn build_succinct(keys: &[&str]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
        let mut sorted: Vec<&str> = keys.to_vec();
        sorted.sort();
        let mut leaves: Vec<u64> = Vec::new();
        let mut bitmap: Vec<u64> = Vec::new();
        let mut labels: Vec<u8> = Vec::new();
        let mut set_bit = |bm: &mut Vec<u64>, i: usize| {
            while i >> 6 >= bm.len() {
                bm.push(0);
            }
            bm[i >> 6] |= 1u64 << (i & 63);
        };
        let mut queue: Vec<(usize, usize, usize)> = vec![(0, sorted.len(), 0)];
        let mut l_idx = 0usize;
        let mut qi = 0;
        while qi < queue.len() {
            let (mut start, end, col) = queue[qi];
            if col == sorted[start].len() {
                start += 1;
                set_bit(&mut leaves, qi);
            }
            let mut j = start;
            while j < end {
                let frm = j;
                while j < end && sorted[j].as_bytes()[col] == sorted[frm].as_bytes()[col] {
                    j += 1;
                }
                queue.push((frm, j, col + 1));
                labels.push(sorted[frm].as_bytes()[col]);
                l_idx += 1; // 0 bit
            }
            set_bit(&mut bitmap, l_idx);
            l_idx += 1;
            qi += 1;
        }
        (leaves, bitmap, labels)
    }

    #[test]
    fn domain_matcher_rule() {
        // keys: suffix baidu.com (root), subdomain-only .qq.com, exact example.com
        let keys = ["moc.udiab\n", "moc.qq.\r", "moc.elpmaxe"];
        let (leaves, bitmap, labels) = build_succinct(&keys);
        let mut raw = vec![0u8, 2, 0]; // default rule, domain item, matcher version
        let write_u64s = |raw: &mut Vec<u8>, v: &[u64]| {
            raw.push(v.len() as u8);
            for x in v {
                raw.extend_from_slice(&x.to_be_bytes());
            }
        };
        write_u64s(&mut raw, &leaves);
        write_u64s(&mut raw, &bitmap);
        raw.push(labels.len() as u8);
        raw.extend_from_slice(&labels);
        raw.push(0xFF);
        raw.push(0);
        let rs = RuleSet::parse(&build_srs(&raw, 1)).unwrap();
        let ctx = |d: &'static str| MatchCtx {
            domain: Some(d),
            ip: None,
            source_ip: None,
            source_port: None,
            port: None,
            network: None,
            query_type: None,
        };
        assert!(rs.matches(&ctx("baidu.com")));
        assert!(rs.matches(&ctx("www.baidu.com")));
        assert!(rs.matches(&ctx("www.qq.com")));
        assert!(!rs.matches(&ctx("qq.com")));
        assert!(rs.matches(&ctx("example.com")));
        assert!(!rs.matches(&ctx("www.example.com")));
        assert!(!rs.matches(&ctx("google.com")));
    }

    #[test]
    fn bad_magic() {
        assert!(RuleSet::parse(b"nope").is_err());
    }

    #[test]
    fn malformed_inputs_rejected_not_panic() {
        // uvarint with 10th byte carrying more than bit 63
        let mut r = Reader { buf: &[0xff; 10], pos: 0 };
        assert!(r.uvarint().is_err());
        // byte_list length near usize::MAX must not overflow pos+n
        let mut buf = vec![0xff; 9];
        buf.push(0x01);
        let mut r = Reader { buf: &buf, pos: 0 };
        assert!(r.byte_list().is_err());
        // rule count larger than the input can hold
        assert!(RuleSet::parse(&build_srs(&[0], 200)).is_err());
        // empty logical AND rule matches nothing
        let rule = HeadlessRule {
            logical: Some((true, Vec::new())),
            ..Default::default()
        };
        let ctx = MatchCtx {
            domain: Some("example.com"),
            ip: None,
            source_ip: None,
            source_port: None,
            port: None,
            network: None,
            query_type: None,
        };
        assert!(!rule_matches(&rule, &ctx));
    }
}
