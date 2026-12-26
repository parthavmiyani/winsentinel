//! System-wide performance measurements.

use crate::util::{CollectError, from_wide, wide, windows_dir};
use serde::Deserialize;
use std::collections::HashMap;
use std::mem::size_of;
use std::time::Duration;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Performance::{
    PDH_FMT, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PdhAddEnglishCounterW,
    PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW,
};
use windows::Win32::System::Power::{
    GetSystemPowerStatus, PowerGetActiveScheme, PowerReadFriendlyName, SYSTEM_POWER_STATUS,
};
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::GetActiveProcessorCount;
use windows::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
use windows::core::{GUID, PCWSTR};
use winsentinel_core::model::{Coverage, DiskHealth, DiskLoad, GpuUse, Performance, Volume};
use winsentinel_core::text::UntrustedText;

const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;
const PDH_MORE_DATA: u32 = 0x8000_07D2;
const DRIVE_FIXED: u32 = 3;
/// Lets values pass 100, for example a CPU limit above its base speed. Missing from the bindings.
const PDH_FMT_NOCAP100: u32 = 0x8000;
const POWER_SAVER: GUID = GUID::from_u128(0xa1841308_3541_4fab_bc81_f71556f20b4a);

const CPU: &str = r"\Processor Information(_Total)\% Processor Time";
const CPU_LIMIT: &str = r"\Processor Information(_Total)\% Performance Limit";
const DPC: &str = r"\Processor Information(_Total)\% DPC Time";
const INTERRUPT: &str = r"\Processor Information(_Total)\% Interrupt Time";
const PAGES: &str = r"\Memory\Pages Input/sec";
const LATENCY: &str = r"\PhysicalDisk(*)\Avg. Disk sec/Transfer";
const QUEUE: &str = r"\PhysicalDisk(*)\Avg. Disk Queue Length";
const IDLE: &str = r"\PhysicalDisk(*)\% Idle Time";
const GPU: &str = r"\GPU Engine(*)\Utilization Percentage";
const THROTTLE: &str = r"\Thermal Zone Information(*)\Throttle Reasons";
const COUNTERS: [&str; 10] = [CPU, CPU_LIMIT, DPC, INTERRUPT, PAGES, LATENCY, QUEUE, IDLE, GPU, THROTTLE];

pub fn cpu_count() -> u32 {
    // SAFETY: takes a plain value and has no other requirements.
    unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) }.max(1)
}

/// Values per instance, averaged over the sample. A counter that never returned data is absent.
#[derive(Default)]
struct Averages(HashMap<&'static str, HashMap<String, (f64, u32)>>);

impl Averages {
    fn add(&mut self, counter: &'static str, instance: String, v: f64) {
        let e = self.0.entry(counter).or_default().entry(instance).or_default();
        e.0 += v;
        e.1 += 1;
    }

    fn single(&self, counter: &str) -> Option<f64> {
        self.0.get(counter)?.values().next().map(|(sum, n)| sum / f64::from((*n).max(1)))
    }

    /// `rounds` is the divisor, so an instance seen only part of the time counts for less.
    fn each(&self, counter: &str, rounds: u32) -> impl Iterator<Item = (&String, f64)> {
        self.0.get(counter).into_iter().flatten().map(move |(k, (sum, _))| (k, sum / f64::from(rounds.max(1))))
    }
}

struct Query(PDH_HQUERY);

impl Drop for Query {
    fn drop(&mut self) {
        // SAFETY: the query was opened by `Counters::open` and is closed once. This also frees its counters.
        unsafe { PdhCloseQuery(self.0) };
    }
}

/// An open query. Rates cover the time between two calls of `collect`.
struct Counters {
    query: Query,
    list: Vec<(&'static str, PDH_HCOUNTER)>,
}

impl Counters {
    fn open() -> Result<Self, CollectError> {
        let mut raw = PDH_HQUERY::default();
        // SAFETY: a null data source means live data; `raw` is a valid out pointer.
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut raw) };
        if status != 0 {
            return Err(CollectError::Pdh(status));
        }
        let query = Query(raw);
        let mut list = Vec::new();
        for path in COUNTERS {
            let w = wide(path);
            let mut c = PDH_HCOUNTER::default();
            // SAFETY: the query is open, `w` is NUL-terminated and `c` is a valid out pointer.
            if unsafe { PdhAddEnglishCounterW(query.0, PCWSTR(w.as_ptr()), 0, &mut c) } == 0 {
                list.push((path, c));
            }
        }
        let new = Self { query, list };
        new.collect(); // The first call only sets the baseline for rates.
        Ok(new)
    }

    fn collect(&self) -> bool {
        // SAFETY: the query is open for as long as `self` lives.
        unsafe { PdhCollectQueryData(self.query.0) == 0 }
    }

    fn read_into(&self, avg: &mut Averages) {
        for (path, c) in &self.list {
            for (name, v) in read(*c) {
                avg.add(path, name, v);
            }
        }
    }
}

/// Samples the counters once per second. Blocks for `seconds`.
fn sample(seconds: u32) -> Result<Averages, CollectError> {
    let counters = Counters::open()?;
    let mut avg = Averages::default();
    for _ in 0..seconds {
        std::thread::sleep(Duration::from_secs(1));
        if counters.collect() {
            counters.read_into(&mut avg);
        }
    }
    Ok(avg)
}

/// Keeps the counters open between samples, which costs far less than a new query each time.
pub struct Live(Counters);

impl Live {
    pub fn open() -> Result<Self, CollectError> {
        Counters::open().map(Self)
    }

    /// Averages since the last call.
    pub fn measure(&self) -> Measured {
        let mut p = Performance { logical_cpus: cpu_count(), ..Default::default() };
        let mut avg = Averages::default();
        if self.0.collect() {
            self.0.read_into(&mut avg);
        }
        let mut coverage = vec![apply(&mut p, &avg, 1)];
        if let Err(e) = memory(&mut p) {
            coverage.push(Coverage::skipped("memory", e.to_string(), None));
        }
        Measured { perf: p, coverage }
    }
}

/// Moves the counter averages into the report.
fn apply(p: &mut Performance, avg: &Averages, rounds: u32) -> Coverage {
    p.cpu_percent = avg.single(CPU).map(|v| v.min(100.0));
    p.cpu_performance_limit_percent = avg.single(CPU_LIMIT);
    p.dpc_percent = avg.single(DPC);
    p.interrupt_percent = avg.single(INTERRUPT);
    p.hard_fault_pages_per_sec = avg.single(PAGES);
    p.thermal_throttle_reasons =
        avg.0.contains_key(THROTTLE).then(|| avg.each(THROTTLE, rounds).map(|(_, v)| v).fold(0.0, f64::max));
    p.disks = disk_load(avg, rounds);
    (p.gpu_percent, p.gpu_top) = gpu(avg, rounds);

    let missing: Vec<&str> =
        COUNTERS.into_iter().filter(|c| !avg.0.contains_key(c)).filter_map(|m| m.split('\\').nth(1)).collect();
    if missing.is_empty() {
        Coverage::ok("performance counters", "All counters were read.")
    } else {
        Coverage::partial(
            "performance counters",
            format!("This PC has no data for: {}.", missing.join(", ")),
            Some("Often normal: some hardware does not report temperatures or GPU use."),
        )
    }
}

/// Current values of a counter, one per instance.
fn read(counter: PDH_HCOUNTER) -> Vec<(String, f64)> {
    let format = PDH_FMT(PDH_FMT_DOUBLE.0 | PDH_FMT_NOCAP100);
    let (mut bytes, mut count) = (0u32, 0u32);
    // SAFETY: without a buffer the call only reports the size needed.
    let status = unsafe { PdhGetFormattedCounterArrayW(counter, format, &mut bytes, &mut count, None) };
    if status != PDH_MORE_DATA || bytes == 0 {
        return Vec::new();
    }
    // u64 elements give the alignment that the items need. The names follow in the same buffer.
    let mut buf = vec![0u64; (bytes as usize).div_ceil(8)];
    let items = buf.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    // SAFETY: `items` is writable for `bytes` bytes and suitably aligned.
    let status = unsafe { PdhGetFormattedCounterArrayW(counter, format, &mut bytes, &mut count, Some(items)) };
    if status != 0 || count as usize * size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>() > buf.len() * 8 {
        return Vec::new();
    }
    // SAFETY: the call succeeded and wrote `count` items, which fit in `buf` as just checked.
    let items = unsafe { std::slice::from_raw_parts(items, count as usize) };
    items
        .iter()
        .filter(|i| i.FmtValue.CStatus <= 1) // valid data or new data
        .filter_map(|i| {
            // SAFETY: names are NUL-terminated strings inside `buf`, and the format requested
            // above makes `doubleValue` the active union field.
            let (name, v) = unsafe { (i.szName.to_string().ok()?, i.FmtValue.Anonymous.doubleValue) };
            v.is_finite().then_some((name, v))
        })
        .collect()
}

/// Measurements, and which of them are missing.
pub struct Measured {
    pub perf: Performance,
    pub coverage: Vec<Coverage>,
}

/// Measures the system. Blocks for `seconds`.
pub fn measure(seconds: u32) -> Measured {
    let mut p = Performance { logical_cpus: cpu_count(), ..Default::default() };
    let mut coverage = Vec::new();

    match sample(seconds) {
        Ok(avg) => coverage.push(apply(&mut p, &avg, seconds)),
        Err(e) => coverage.push(Coverage::skipped(
            "performance counters",
            e.to_string(),
            Some("Rebuild the counters with: lodctr /R"),
        )),
    }
    if let Err(e) = memory(&mut p) {
        coverage.push(Coverage::skipped("memory", e.to_string(), None));
    }
    slow(&mut p, &mut coverage);
    Measured { perf: p, coverage }
}

/// Facts that change slowly or cost more to read. `p.disks` must be filled in already.
pub fn slow(p: &mut Performance, coverage: &mut Vec<Coverage>) {
    power(p);
    p.uptime_hours = uptime_secs() / 3600;
    p.volumes = volumes();
    match disk_health(&p.disks) {
        Ok(d) => {
            coverage.push(Coverage::ok(
                "disk health",
                format!("{} disks. Basic state only, not detailed SMART data.", d.len()),
            ));
            p.disk_health = d;
        }
        Err(e) => coverage.push(Coverage::skipped("disk health", e.to_string(), Some("Run as administrator."))),
    }
}

/// Seconds since Windows started, including sleep.
pub fn uptime_secs() -> u64 {
    // SAFETY: takes no arguments and cannot fail.
    unsafe { GetTickCount64() / 1000 }
}

/// Seconds since Windows started that the PC spent asleep.
pub fn asleep_secs() -> u64 {
    let mut awake = 0u64;
    // SAFETY: `awake` is a valid out pointer.
    let ok = unsafe { QueryUnbiasedInterruptTime(&mut awake) };
    if ok.as_bool() { uptime_secs().saturating_sub(awake / 10_000_000) } else { 0 }
}

fn disk_load(avg: &Averages, rounds: u32) -> Vec<DiskLoad> {
    let get = |c: &str, name: &str| avg.each(c, rounds).find(|(k, _)| k.as_str() == name).map_or(0.0, |(_, v)| v);
    let mut out: Vec<DiskLoad> = avg
        .each(IDLE, rounds)
        .filter(|(name, _)| name.as_str() != "_Total")
        .map(|(name, idle)| DiskLoad {
            name: UntrustedText::path(name),
            avg_latency_ms: get(LATENCY, name) * 1000.0,
            avg_queue: get(QUEUE, name),
            busy_percent: (100.0 - idle).clamp(0.0, 100.0),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Instances look like `pid_123_luid_0x0_0x1_phys_0_eng_3_engtype_3D`.
fn gpu(avg: &Averages, rounds: u32) -> (Option<f64>, Vec<GpuUse>) {
    if !avg.0.contains_key(GPU) {
        return (None, Vec::new());
    }
    let mut engines: HashMap<&str, f64> = HashMap::new();
    let mut pids: HashMap<u32, f64> = HashMap::new();
    for (name, v) in avg.each(GPU, rounds) {
        let Some((pid, engine)) = name.strip_prefix("pid_").and_then(|r| r.split_once('_')) else { continue };
        *engines.entry(engine).or_default() += v;
        if let Ok(pid) = pid.parse() {
            // Engines work side by side, so a process is as busy as its busiest engine.
            let e = pids.entry(pid).or_default();
            *e = f64::max(*e, v);
        }
    }
    let busiest = engines.values().copied().fold(0.0, f64::max).min(100.0);
    let mut top: Vec<GpuUse> = pids
        .into_iter()
        .filter(|(_, v)| *v >= 1.0)
        .map(|(pid, percent)| GpuUse { pid, name: UntrustedText::path(""), percent })
        .collect();
    top.sort_by(|a, b| b.percent.total_cmp(&a.percent));
    top.truncate(5);
    (Some(busiest), top)
}

fn memory(p: &mut Performance) -> Result<(), CollectError> {
    let mut i = PERFORMANCE_INFORMATION { cb: size_of::<PERFORMANCE_INFORMATION>() as u32, ..Default::default() };
    let size = i.cb;
    // SAFETY: `i` is writable and `size` is its exact size.
    unsafe { GetPerformanceInfo(&mut i, size) }?;
    let page = i.PageSize as u64;
    p.ram_total = i.PhysicalTotal as u64 * page;
    p.ram_available = i.PhysicalAvailable as u64 * page;
    p.commit_used = i.CommitTotal as u64 * page;
    p.commit_limit = i.CommitLimit as u64 * page;
    Ok(())
}

fn power(p: &mut Performance) {
    let mut s = SYSTEM_POWER_STATUS::default();
    // SAFETY: `s` is a valid out pointer.
    if unsafe { GetSystemPowerStatus(&mut s) }.is_ok() {
        p.on_ac_power = match s.ACLineStatus {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
    }
    let mut guid: *mut GUID = std::ptr::null_mut();
    // SAFETY: `guid` is a valid out pointer; Windows allocates the result.
    if unsafe { PowerGetActiveScheme(None, &mut guid) }.is_err() || guid.is_null() {
        return;
    }
    // SAFETY: the call succeeded, so `guid` points to a GUID. It is copied, then freed once.
    let scheme = unsafe {
        let g = *guid;
        LocalFree(Some(HLOCAL(guid.cast())));
        g
    };
    if scheme == POWER_SAVER {
        // Plan names are translated; use the English one so that the rule recognises it.
        p.power_plan = Some(UntrustedText::path("Power saver"));
        return;
    }
    let mut buf = [0u16; 256];
    let mut bytes = size_of_val(&buf) as u32;
    // SAFETY: `buf` is writable for `bytes` bytes, and `scheme` lives through the call.
    let r =
        unsafe { PowerReadFriendlyName(None, Some(&scheme), None, None, Some(buf.as_mut_ptr().cast()), &mut bytes) };
    if r.is_ok() {
        p.power_plan = Some(UntrustedText::path(&from_wide(&buf)));
    }
}

fn system_drive() -> Option<String> {
    windows_dir().and_then(|w| w.get(..2).map(str::to_uppercase))
}

fn volumes() -> Vec<Volume> {
    let system = system_drive();
    // SAFETY: takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for (i, letter) in ('A'..='Z').enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = wide(&format!("{letter}:\\"));
        let name = PCWSTR(root.as_ptr());
        let (mut free, mut total) = (0u64, 0u64);
        // SAFETY: `name` is NUL-terminated and the out pointers are valid.
        let ok = unsafe {
            GetDriveTypeW(name) == DRIVE_FIXED
                && GetDiskFreeSpaceExW(name, None, Some(&mut total), Some(&mut free)).is_ok()
        };
        if ok && total > 0 {
            let root = format!("{letter}:");
            out.push(Volume { system: system.as_ref() == Some(&root), root, total, free });
        }
    }
    out
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_PhysicalDisk", rename_all = "PascalCase")]
struct PhysicalDisk {
    device_id: Option<String>,
    friendly_name: Option<String>,
    health_status: Option<u16>,
    media_type: Option<u16>,
}

fn disk_health(loads: &[DiskLoad]) -> Result<Vec<DiskHealth>, wmi::WMIError> {
    crate::util::init_com();
    let conn = wmi::WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\Storage")?;
    let disks: Vec<PhysicalDisk> = conn.query()?;
    // Counter instances are named "<disk number> <drive letters>", e.g. "0 C: D:".
    let system_disk = system_drive().and_then(|drive| {
        loads.iter().find_map(|l| {
            let mut parts = l.name.as_str().split(' ');
            let number = parts.next()?;
            parts.any(|p| p.eq_ignore_ascii_case(&drive)).then(|| number.to_owned())
        })
    });
    Ok(disks
        .into_iter()
        .map(|d| DiskHealth {
            name: UntrustedText::path(d.friendly_name.as_deref().unwrap_or("unnamed disk")),
            health: match d.health_status {
                Some(0) => "healthy",
                Some(1) => "warning",
                Some(2) => "unhealthy",
                _ => "unknown",
            },
            media: match d.media_type {
                Some(3) => "hdd",
                Some(4) => "ssd",
                _ => "unknown",
            },
            system: system_disk.as_ref().zip(d.device_id.as_ref()).map(|(a, b)| a == b),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_this_pc() {
        let m = measure(1);
        assert!(m.perf.ram_total > 0 && m.perf.commit_limit > 0);
        assert!(m.perf.cpu_percent.is_some_and(|c| (0.0..=100.0).contains(&c)));
        assert!(m.perf.volumes.iter().any(|v| v.system && v.free <= v.total));
        assert!(m.perf.power_plan.is_some());
    }

    #[test]
    fn live_counters_can_be_read_again_and_again() {
        let live = Live::open().unwrap();
        for _ in 0..2 {
            std::thread::sleep(Duration::from_millis(1100));
            let m = live.measure();
            assert!(m.perf.cpu_percent.is_some() && m.perf.ram_total > 0 && !m.perf.disks.is_empty());
        }
        assert!(asleep_secs() <= uptime_secs());
    }

    #[test]
    fn gpu_instances_are_grouped_by_engine() {
        let mut a = Averages::default();
        for (n, v) in [("pid_1_luid_a_eng_0", 30.0), ("pid_2_luid_a_eng_0", 40.0), ("pid_1_luid_a_eng_1", 10.0)] {
            a.add(GPU, n.into(), v);
        }
        let (busy, top) = gpu(&a, 1);
        assert_eq!(busy, Some(70.0));
        assert_eq!((top[0].pid, top[0].percent), (2, 40.0));
    }
}
