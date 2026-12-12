//! SMART data through smartctl (smartmontools) in JSON mode, on Linux and Windows alike. Optional:
//! without smartctl, or without the rights to query the disk, no `smart.*`/`nvme.*` keys appear.
//!
//! Every ATA attribute with a valid value is reported as `smart.<id>_<name>.{raw,normalized,
//! worst,threshold}` (id zero-padded to three digits so keys sort by id), and every numeric field
//! of the `NVMe` health log as `nvme.*`.

use std::process::Command;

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

/// Reads SMART for the disk `device` (`/dev/sda`, `/dev/nvme0`, Windows `/dev/pd0`) into `p`.
pub(crate) fn fill(p: &mut Props, device: &str) {
    let Some(exe) = smartctl() else {
        return;
    };
    // `-n standby`: don't spin up a sleeping HDD just to read counters.
    let Ok(out) = Command::new(exe)
        .args(["--json=c", "-a", "-n", "standby", device])
        .output()
    else {
        return;
    };
    if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
        apply(p, &v);
    }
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
    if let Some(n) = v["ata_smart_error_log"]["summary"]["count"].as_u64() {
        p.uint("smart.error_log_count", n);
    }
    if let Some(table) = v["ata_smart_attributes"]["table"].as_array() {
        for a in table {
            ata_attribute(p, a);
        }
    }
    nvme_log(p, &v["nvme_smart_health_information_log"]);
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
