//! SMART data through smartctl (smartmontools) in JSON mode, on Linux and Windows alike. Optional:
//! without smartctl, or without the rights to query the disk, no `smart.*`/`nvme.*` keys appear.
//!
//! Every ATA attribute with a valid value is reported as `smart.<id>_<name>.{raw,normalized,
//! worst,threshold}` (id zero-padded to three digits so keys sort by id), and every numeric field
//! of the `NVMe` health log as `nvme.*`. `smart.read_at` is when the disk was asked. Without data,
//! `smart.unavailable` says why, so "unknown" is never mistaken for "healthy".

use std::collections::HashMap;
use std::process::Command;
use std::sync::Mutex;

use serde_json::Value;

use crate::props::{Props, segment};

/// Where smartctl may be.
fn smartctl() -> Option<&'static str> {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\smartmontools\bin\smartctl.exe",
            "smartctl.exe",
        ]
    } else {
        &["/usr/sbin/smartctl", "/usr/bin/smartctl", "smartctl"]
    };
    candidates
        .iter()
        .find(|c| !c.contains(['/', '\\']) || std::path::Path::new(c).exists())
        .copied()
}

/// `smart.unavailable`: the report was about another disk than the kernel has there.
pub(crate) const MISMATCH: &str = "identity_mismatch";
/// `smart.unavailable`: asleep, and not read since the Agent started.
const STANDBY: &str = "standby";
const NO_ACCESS: &str = "no_access";
const NO_SMARTCTL: &str = "no_smartctl";
const UNSUPPORTED: &str = "unsupported";

/// The last good reading of each disk, by disk id. A sleeping disk isn't woken: it shows this one
/// with its own `smart.read_at`. A fresh one is reused, as a disk is asked about once for each
/// Volume on it and once for itself.
static LAST: Mutex<Option<HashMap<String, (Props, i64)>>> = Mutex::new(None);
const FRESH_NS: i64 = 60 * 1_000_000_000;

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Reads SMART of the disk `id` through its device node (`/dev/sda`, Windows `/dev/pd0`; `None`
/// when there is none) into `p`. `is_it` decides whether a report is about that disk; if not,
/// nothing of it is used.
pub(crate) fn fill(p: &mut Props, id: &str, device: Option<&str>, is_it: impl Fn(&Value) -> bool) {
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let last = last.get_or_insert_with(HashMap::new);
    let now = now_ns();
    if let Some((props, at)) = last.get(id)
        && (0..FRESH_NS).contains(&now.saturating_sub(*at))
    {
        p.extend(props.clone());
        return;
    }
    let outcome = match device {
        Some(device) => ask(device),
        None => Err(NO_ACCESS),
    };
    match outcome {
        Ok(v) if is_it(&v) => {
            let mut props = Props::default();
            apply(&mut props, &v);
            props.flag("disk.asleep", false);
            props.time_ns("smart.read_at", now);
            last.insert(id.to_owned(), (props.clone(), now));
            p.extend(props);
        }
        Ok(_) => {
            tracing::warn!(id, device, "smartctl reported another disk; ignored");
            p.text("smart.unavailable", MISMATCH);
        }
        Err(STANDBY) => {
            p.flag("disk.asleep", true);
            match last.get(id) {
                Some((props, _)) => p.extend(props.subset(&["smart.", "nvme."])),
                None => p.text("smart.unavailable", STANDBY),
            }
        }
        Err(why) => p.text("smart.unavailable", why),
    }
}

/// smartctl's report on `device`, or why there is no health data in it.
fn ask(device: &str) -> Result<Value, &'static str> {
    let exe = smartctl().ok_or(NO_SMARTCTL)?;
    // `-n standby`: don't spin up a sleeping HDD just to read counters.
    let out = Command::new(exe)
        .args(["--json=c", "-x", "-n", "standby", device])
        .output()
        .map_err(|_| NO_SMARTCTL)?;
    let v = serde_json::from_slice::<Value>(&out.stdout).map_err(|_| UNSUPPORTED)?;
    match no_data(&v) {
        Some(why) => Err(why),
        None => Ok(v),
    }
}

/// Why a report holds no health data; `None` when it does.
fn no_data(v: &Value) -> Option<&'static str> {
    let health = [
        "smart_status",
        "ata_smart_attributes",
        "nvme_smart_health_information_log",
    ];
    if health.iter().any(|k| v[k].is_object()) {
        return None;
    }
    let messages: Vec<String> = v["smartctl"]["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| Some(m["string"].as_str()?.to_lowercase()))
        .collect();
    let says = |words: &[&str]| messages.iter().any(|m| words.iter().any(|w| m.contains(w)));
    Some(if says(&["standby mode", "sleep mode"]) {
        STANDBY
    } else if says(&[
        "permission denied",
        "not permitted",
        "no such device",
        "no such file",
    ]) {
        NO_ACCESS
    } else {
        UNSUPPORTED
    })
}

/// Copies what smartctl reported into `p`; smartctl's model, serial and firmware win over the
/// OS's guesses.
pub(crate) fn apply(p: &mut Props, v: &Value) {
    for (json, key) in [
        ("model_name", "disk.model"),
        ("serial_number", "disk.serial"),
        ("firmware_version", "disk.firmware"),
        ("model_family", "disk.family"),
    ] {
        if let Some(s) = v[json].as_str() {
            p.text(key, s);
        }
    }
    if let Some(s) = v["form_factor"]["name"].as_str() {
        p.text("disk.form_factor", s);
    }
    if let Some(ok) = v["smart_status"]["passed"].as_bool() {
        p.flag("smart.passed", ok);
    }
    if let Some(h) = v["power_on_time"]["hours"].as_u64() {
        p.uint("smart.power_on_hours", h);
    }
    if let Some(c) = v["power_cycle_count"].as_u64() {
        p.uint("smart.power_cycle_count", c);
    }
    if let Some(t) = v["temperature"]["current"].as_f64() {
        p.float("disk.temperature_c", t);
    }
    if let Some(r) = v["rotation_rate"].as_u64() {
        p.flag("disk.rotational", r > 0);
        if r > 0 {
            p.uint("disk.rotation_rpm", r);
        }
    }
    if let Some(b) = v["logical_block_size"].as_u64() {
        p.uint("disk.logical_sector_bytes", b);
    }
    if let Some(b) = v["physical_block_size"].as_u64() {
        p.uint("disk.physical_sector_bytes", b);
    }
    if let Some(b) = v["user_capacity"]["bytes"].as_u64() {
        p.uint("disk.size_bytes", b);
    }
    if let Some(t) = v["trim"]["supported"].as_bool() {
        p.flag("disk.trim", t);
    }
    let errors = &v["ata_smart_error_log"];
    if let Some(n) = errors["extended"]["count"]
        .as_u64()
        .or_else(|| errors["summary"]["count"].as_u64())
    {
        p.uint("smart.error_log_count", n);
    }
    self_test(p, v);
    nvme_identity(p, v);
    if let Some(table) = v["ata_smart_attributes"]["table"].as_array() {
        for a in table {
            ata_attribute(p, a);
        }
    }
    nvme_log(p, &v["nvme_smart_health_information_log"]);
}

/// The last self-test and whether one is running, from the ATA or `NVMe` self-test log.
fn self_test(p: &mut Props, v: &Value) {
    let ata = &v["ata_smart_self_test_log"];
    let ata_last = ata["extended"]["table"]
        .get(0)
        .or_else(|| ata["standard"]["table"].get(0));
    if let Some(t) = ata_last {
        p.text(
            "smart.self_test.last_result",
            &test_result(&t["type"], &t["status"]),
        );
        if let Some(h) = t["lifetime_hours"].as_u64() {
            p.uint("smart.self_test.last_power_on_hours", h);
        }
    }
    // ATA self-test execution status: high nibble 0xF = running.
    if let Some(s) = v["ata_smart_data"]["self_test"]["status"]["value"].as_u64() {
        p.flag("smart.self_test.in_progress", s >> 4 == 0xF);
    }
    let nvme = &v["nvme_self_test_log"];
    if let Some(op) = nvme["current_self_test_operation"]["value"].as_u64() {
        p.flag("smart.self_test.in_progress", op != 0);
    }
    if let Some(t) = nvme["table"].get(0) {
        p.text(
            "smart.self_test.last_result",
            &test_result(&t["self_test_code"], &t["self_test_result"]),
        );
        if let Some(h) = t["power_on_hours"].as_u64() {
            p.uint("smart.self_test.last_power_on_hours", h);
        }
    }
    // A self-test log without rows: the disk has never run one.
    if !p.has("smart.self_test.last_result") && (ata.is_object() || nvme.is_object()) {
        p.text("smart.self_test.last_result", NEVER_RUN);
    }
}

/// `smart.self_test.last_result` of a disk whose self-test log is empty.
const NEVER_RUN: &str = "Never run";

/// `Extended offline: Aborted by host` from a self-test log row's type and status.
fn test_result(kind: &Value, status: &Value) -> String {
    match (kind["string"].as_str(), status["string"].as_str()) {
        (Some(k), Some(s)) => format!("{k}: {s}"),
        (None, Some(s)) => s.to_owned(),
        (Some(k), None) => k.to_owned(),
        (None, None) => String::new(),
    }
}

/// `NVMe` Identify Controller and Namespace fields as smartctl reports them.
fn nvme_identity(p: &mut Props, v: &Value) {
    if let Some(s) = v["nvme_version"]["string"].as_str() {
        p.text("nvme.version", s);
    }
    for (json, key) in [
        ("nvme_number_of_namespaces", "nvme.namespaces_count"),
        ("nvme_ieee_oui_identifier", "disk.ieee_oui"),
    ] {
        if let Some(n) = v[json].as_u64() {
            p.uint(key, n);
        }
    }
    if let Some(n) = v["nvme_pci_vendor"]["id"].as_u64() {
        p.uint("disk.pci_vendor_id", n);
    }
    let thresholds = &v["nvme_composite_temperature_threshold"];
    for (json, key) in [
        ("warning", "nvme.warning_temperature_threshold_c"),
        ("critical", "nvme.critical_temperature_threshold_c"),
    ] {
        if let Some(c) = thresholds[json].as_f64() {
            p.float(key, c);
        }
    }
    if let Some(ns) = v["nvme_namespaces"].get(0) {
        if let Some(n) = ns["formatted_lba_size"].as_u64() {
            p.uint("nvme.lba_bytes", n);
        }
        if let (Some(oui), Some(ext)) =
            (ns["eui64"]["oui"].as_u64(), ns["eui64"]["ext_id"].as_u64())
        {
            p.text("nvme.eui64", &format!("{oui:06x}{ext:010x}"));
        }
    }
    if let Some(n) = v["nvme_firmware_update_capabilities"]["slots"].as_u64() {
        p.uint("nvme.firmware_slots_count", n);
    }
    // MDTS is in units of the minimum memory page size, which smartctl takes as 4 KiB.
    if let Some(pages) = v["nvme_maximum_data_transfer_pages"].as_u64() {
        p.uint("nvme.max_transfer_bytes", pages.saturating_mul(4096));
    }
    let max_w = v["nvme_power_states"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let m = &s["max_power"];
            let value = m["value"].as_f64()?;
            let scale = i32::try_from(m["scale"].as_i64()?).ok()?;
            Some(value / 10f64.powi(scale))
        })
        .fold(None, |best: Option<f64>, w| {
            Some(best.map_or(w, |b| b.max(w)))
        });
    if let Some(w) = max_w {
        p.float("nvme.max_power_w", w);
    }
}

/// One row of smartctl's `ata_smart_attributes.table`.
fn ata_attribute(p: &mut Props, a: &Value) {
    let Some(id) = a["id"].as_u64().filter(|&id| (1..=255).contains(&id)) else {
        return;
    };
    let name = a["name"].as_str().map(segment).unwrap_or_default();
    let base = if name.is_empty() {
        format!("smart.{id:03}")
    } else {
        format!("smart.{id:03}_{name}")
    };
    for (json, suffix) in [
        ("value", "normalized"),
        ("worst", "worst"),
        ("thresh", "threshold"),
    ] {
        if let Some(n) = a[json].as_u64() {
            p.uint(&format!("{base}.{suffix}"), n);
        }
    }
    if let Some(raw) = a["raw"]["value"].as_u64() {
        p.uint(&format!("{base}.raw"), raw);
    }
    if let Some(when) = a["when_failed"].as_str() {
        p.text(&format!("{base}.failed"), when);
    }
}

/// `NVMe` "data units" are thousands of 512-byte blocks.
const NVME_DATA_UNIT: u64 = 512_000;

/// smartctl's `nvme_smart_health_information_log`: known fields under their unit-suffixed key,
/// any other number as `nvme.<field>`.
fn nvme_log(p: &mut Props, log: &Value) {
    let Some(fields) = log.as_object() else {
        return;
    };
    for (name, value) in fields {
        if name == "temperature_sensors" {
            for (i, t) in value.as_array().into_iter().flatten().enumerate() {
                if let Some(c) = t.as_f64() {
                    p.float(&format!("nvme.temperature_sensor_{}_c", i + 1), c);
                }
            }
            continue;
        }
        if name == "temperature" {
            if let Some(c) = value.as_f64() {
                p.float("nvme.temperature_c", c);
            }
            continue;
        }
        let Some(n) = value.as_u64() else {
            continue;
        };
        match name.as_str() {
            "data_units_read" => p.uint("nvme.data_read_bytes", n.saturating_mul(NVME_DATA_UNIT)),
            "data_units_written" => {
                p.uint("nvme.data_written_bytes", n.saturating_mul(NVME_DATA_UNIT));
            }
            other => {
                let key = match other {
                    "critical_warning" => "nvme.critical_warning",
                    "available_spare" => "nvme.available_spare_pct",
                    "available_spare_threshold" => "nvme.available_spare_threshold_pct",
                    "percentage_used" => "nvme.percentage_used_pct",
                    "host_reads" => "nvme.host_read_commands_count",
                    "host_writes" => "nvme.host_write_commands_count",
                    "controller_busy_time" => "nvme.controller_busy_minutes",
                    "power_cycles" => "nvme.power_cycles_count",
                    "power_on_hours" => "nvme.power_on_hours",
                    "unsafe_shutdowns" => "nvme.unsafe_shutdowns_count",
                    "media_errors" => "nvme.media_errors_count",
                    "num_err_log_entries" => "nvme.error_log_entries_count",
                    "warning_temp_time" => "nvme.warning_temperature_minutes",
                    "critical_comp_time" => "nvme.critical_temperature_minutes",
                    _ => "",
                };
                if key.is_empty() {
                    p.uint(&format!("nvme.{}", segment(other)), n);
                } else {
                    p.uint(key, n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_data_says_why() {
        let report = |text: &str| serde_json::json!({ "smartctl": { "exit_status": 2, "messages": [{ "string": text }] } });
        let why = |text: &str| super::no_data(&report(text));
        assert_eq!(why("Device is in STANDBY mode, exit(2)"), Some("standby"));
        assert_eq!(
            why("Smartctl open device: /dev/sda failed: Operation not permitted"),
            Some("no_access")
        );
        assert_eq!(why("/dev/sda: Unknown USB bridge"), Some("unsupported"));
        let healthy = serde_json::json!({ "smart_status": { "passed": true } });
        assert_eq!(super::no_data(&healthy), None);
    }

    #[test]
    fn empty_self_test_log_is_never_run() -> anyhow::Result<()> {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"nvme_self_test_log":{"current_self_test_operation":{"value":0}}}"#,
        )?;
        let mut p = crate::props::Props::default();
        super::self_test(&mut p, &v);
        assert_eq!(
            p.get_text("smart.self_test.last_result"),
            Some(super::NEVER_RUN)
        );
        Ok(())
    }

    use findex_proto::v1::property_value::Kind;

    use super::*;

    #[test]
    fn device_without_smart_adds_no_smart_keys() -> anyhow::Result<()> {
        let v: Value = serde_json::from_str(
            r#"{"smartctl":{"exit_status":4,"messages":[{"string":"/dev/sda: Unknown USB bridge [0x0781:0x5581 (0x100)]\nPlease specify device type with the -d option.","severity":"error"}]},
                "device":{"name":"/dev/sda","type":"scsi"},"smart_support":{"available":false}}"#,
        )?;
        let mut p = Props::default();
        p.text("disk.model", "Ultra");
        apply(&mut p, &v);
        assert_eq!(p.get_text("disk.model"), Some("Ultra"));
        assert!(!p.has("smart.passed") && !p.has("smart.power_on_hours"));
        Ok(())
    }

    #[test]
    fn ata_report_lists_every_attribute() -> anyhow::Result<()> {
        let ata: Value = serde_json::from_str(
            r#"{"model_name":"Example SSD 480GB","serial_number":"EX0001","firmware_version":"1.0",
                "smart_status":{"passed":true},"power_on_time":{"hours":1234},"power_cycle_count":56,
                "temperature":{"current":35},"rotation_rate":0,"trim":{"supported":true},
                "ata_smart_attributes":{"table":[
                  {"id":5,"name":"Reallocated_Sector_Ct","value":100,"worst":100,"thresh":10,"when_failed":"","raw":{"value":2}},
                  {"id":177,"name":"Wear_Leveling_Count","value":93,"worst":93,"thresh":0,"raw":{"value":70}},
                  {"id":0,"name":"bogus","value":1}]}}"#,
        )?;
        let mut p = Props::default();
        p.text("disk.serial", "naa.0000");
        apply(&mut p, &ata);
        assert_eq!(p.get_text("disk.model"), Some("Example SSD 480GB"));
        assert_eq!(p.get_text("disk.serial"), Some("EX0001"));
        assert_eq!(p.get("smart.passed"), Some(&Kind::Flag(true)));
        assert_eq!(p.get_int("smart.power_on_hours"), Some(1234));
        assert_eq!(p.get("disk.temperature_c"), Some(&Kind::Float(35.0)));
        assert_eq!(p.get("disk.rotational"), Some(&Kind::Flag(false)));
        assert!(!p.has("disk.rotation_rpm"));
        assert_eq!(p.get_int("smart.005_reallocated_sector_ct.raw"), Some(2));
        assert_eq!(
            p.get_int("smart.005_reallocated_sector_ct.threshold"),
            Some(10)
        );
        assert!(
            !p.has("smart.005_reallocated_sector_ct.failed"),
            "empty = never failed"
        );
        assert_eq!(
            p.get_int("smart.177_wear_leveling_count.normalized"),
            Some(93)
        );
        assert!(
            !p.has("smart.000_bogus.normalized"),
            "id 0 is not an attribute"
        );
        Ok(())
    }

    #[test]
    fn ata_logs_give_self_test_and_errors() -> anyhow::Result<()> {
        let v: Value = serde_json::from_str(
            r#"{"ata_smart_data":{"self_test":{"status":{"value":249,"string":"in progress"}}},
                "ata_smart_error_log":{"extended":{"count":12}},
                "ata_smart_self_test_log":{"extended":{"table":[
                  {"type":{"value":2,"string":"Extended offline"},
                   "status":{"value":25,"string":"Aborted by host"},"lifetime_hours":4321}]}}}"#,
        )?;
        let mut p = Props::default();
        apply(&mut p, &v);
        assert_eq!(p.get_int("smart.error_log_count"), Some(12));
        assert_eq!(
            p.get_text("smart.self_test.last_result"),
            Some("Extended offline: Aborted by host")
        );
        assert_eq!(p.get_int("smart.self_test.last_power_on_hours"), Some(4321));
        assert_eq!(
            p.get("smart.self_test.in_progress"),
            Some(&Kind::Flag(true))
        );
        Ok(())
    }

    #[test]
    fn nvme_identity_fields() -> anyhow::Result<()> {
        let v: Value = serde_json::from_str(
            r#"{"nvme_pci_vendor":{"id":4096,"subsystem_id":4096},"nvme_ieee_oui_identifier":1193046,
                "nvme_version":{"string":"1.4","value":66560},"nvme_number_of_namespaces":1,
                "nvme_namespaces":[{"id":1,"formatted_lba_size":512,"eui64":{"oui":1193046,"ext_id":42}}],
                "nvme_firmware_update_capabilities":{"value":22,"slots":3},
                "nvme_maximum_data_transfer_pages":64,
                "nvme_composite_temperature_threshold":{"warning":80,"critical":85},
                "nvme_power_states":[{"max_power":{"value":350,"scale":2}},{"max_power":{"value":7,"scale":1}},
                  {"max_power":{"value":50,"scale":4}}],
                "nvme_self_test_log":{"current_self_test_operation":{"value":0},"table":[
                  {"self_test_code":{"string":"Short"},"self_test_result":{"value":0,"string":"Completed without error"},
                   "power_on_hours":99}]}}"#,
        )?;
        let mut p = Props::default();
        apply(&mut p, &v);
        assert_eq!(p.get_text("nvme.version"), Some("1.4"));
        assert_eq!(p.get_int("nvme.namespaces_count"), Some(1));
        assert_eq!(p.get_int("nvme.lba_bytes"), Some(512));
        assert_eq!(p.get_text("nvme.eui64"), Some("123456000000002a"));
        assert_eq!(p.get_int("disk.pci_vendor_id"), Some(4096));
        assert_eq!(p.get_int("disk.ieee_oui"), Some(1_193_046));
        assert_eq!(p.get_int("nvme.firmware_slots_count"), Some(3));
        assert_eq!(p.get_int("nvme.max_transfer_bytes"), Some(262_144));
        assert_eq!(p.get("nvme.max_power_w"), Some(&Kind::Float(3.5)));
        assert_eq!(
            p.get("nvme.critical_temperature_threshold_c"),
            Some(&Kind::Float(85.0))
        );
        assert_eq!(
            p.get("smart.self_test.in_progress"),
            Some(&Kind::Flag(false))
        );
        assert_eq!(
            p.get_text("smart.self_test.last_result"),
            Some("Short: Completed without error")
        );
        assert_eq!(p.get_int("smart.self_test.last_power_on_hours"), Some(99));
        Ok(())
    }

    #[test]
    fn nvme_report_maps_units() -> anyhow::Result<()> {
        let nvme: Value = serde_json::from_str(
            r#"{"smart_status":{"passed":false},"nvme_smart_health_information_log":{
                "critical_warning":0,"temperature":41,"available_spare":100,"percentage_used":4,
                "data_units_read":2,"media_errors":0,"temperature_sensors":[41,52],"new_field":7}}"#,
        )?;
        let mut p = Props::default();
        apply(&mut p, &nvme);
        assert_eq!(p.get("smart.passed"), Some(&Kind::Flag(false)));
        assert_eq!(p.get_int("nvme.percentage_used_pct"), Some(4));
        assert_eq!(p.get_int("nvme.data_read_bytes"), Some(1_024_000));
        assert_eq!(p.get_int("nvme.media_errors_count"), Some(0));
        assert_eq!(p.get("nvme.temperature_c"), Some(&Kind::Float(41.0)));
        assert_eq!(
            p.get("nvme.temperature_sensor_2_c"),
            Some(&Kind::Float(52.0))
        );
        assert_eq!(
            p.get_int("nvme.new_field"),
            Some(7),
            "unknown fields are kept"
        );
        Ok(())
    }
}
