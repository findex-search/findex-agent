//! SMART data through smartctl (smartmontools) in JSON mode, on Linux and Windows alike. Optional:
//! without smartctl, or without the rights to query the disk, the fields stay empty.

use std::process::Command;

use findex_proto::v1::DiskInfo;
use serde_json::Value;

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

/// Reads SMART for the disk `device` (`/dev/sda`, `/dev/nvme0`, Windows `/dev/pd0`) into `d`.
pub(crate) fn fill(d: &mut DiskInfo, device: &str) {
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
        apply(d, &v);
    }
}

/// Copies what smartctl reported into `d`; smartctl's model and serial win over sysfs guesses.
pub(crate) fn apply(d: &mut DiskInfo, v: &Value) {
    let text = |k: &str| v[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    if let Some(m) = text("model_name") {
        m.clone_into(&mut d.model);
    }
    if let Some(s) = text("serial_number") {
        s.clone_into(&mut d.serial);
    }
    if let Some(f) = text("firmware_version") {
        f.clone_into(&mut d.firmware);
    }
    if let Some(ok) = v["smart_status"]["passed"].as_bool() {
        d.health = if ok { "ok" } else { "failing" }.into();
    }
    d.power_on_hours = v["power_on_time"]["hours"].as_u64().or(d.power_on_hours);
    d.power_cycles = v["power_cycle_count"].as_u64().or(d.power_cycles);
    if let Some(t) = v["temperature"]["current"]
        .as_i64()
        .and_then(|t| i32::try_from(t).ok())
    {
        d.temperature_c = Some(t);
    }
    if let Some(r) = v["rotation_rate"].as_u64() {
        d.rotational = Some(r > 0);
    }
    let nvme = &v["nvme_smart_health_information_log"];
    if let Some(p) = nvme["percentage_used"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
    {
        d.wear_percent = Some(p);
    }
    if let Some(e) = nvme["media_errors"].as_u64() {
        d.bad_sectors = Some(e);
    }
    // ATA: Reallocated_Sector_Ct (id 5); wear from Percent_Lifetime_Remain (202) or
    // Wear_Leveling_Count (177, normalized value = life left).
    if let Some(table) = v["ata_smart_attributes"]["table"].as_array() {
        let attr = |id: u64| table.iter().find(|a| a["id"].as_u64() == Some(id));
        if let Some(raw) = attr(5).and_then(|a| a["raw"]["value"].as_u64()) {
            d.bad_sectors = Some(raw);
        }
        if let Some(left) = attr(202)
            .or_else(|| attr(177))
            .and_then(|a| a["value"].as_u64())
            && left <= 100
        {
            d.wear_percent = u32::try_from(100 - left).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ata_and_nvme_reports() -> anyhow::Result<()> {
        let ata: Value = serde_json::from_str(
            r#"{"model_name":"Example SSD 480GB","serial_number":"EX0001","firmware_version":"1.0",
                "smart_status":{"passed":true},"power_on_time":{"hours":1234},"power_cycle_count":56,
                "temperature":{"current":35},"rotation_rate":0,
                "ata_smart_attributes":{"table":[{"id":5,"value":100,"raw":{"value":2}},
                                                 {"id":177,"value":93,"raw":{"value":70}}]}}"#,
        )?;
        let mut d = DiskInfo {
            serial: "naa.0000".into(),
            ..DiskInfo::default()
        };
        apply(&mut d, &ata);
        assert_eq!(
            (d.model.as_str(), d.serial.as_str()),
            ("Example SSD 480GB", "EX0001")
        );
        assert_eq!(
            (d.health.as_str(), d.power_on_hours, d.power_cycles),
            ("ok", Some(1234), Some(56))
        );
        assert_eq!(
            (d.temperature_c, d.rotational, d.bad_sectors, d.wear_percent),
            (Some(35), Some(false), Some(2), Some(7))
        );

        let nvme: Value = serde_json::from_str(
            r#"{"smart_status":{"passed":false},"nvme_smart_health_information_log":{"percentage_used":4,"media_errors":0}}"#,
        )?;
        let mut d = DiskInfo::default();
        apply(&mut d, &nvme);
        assert_eq!(
            (d.health.as_str(), d.wear_percent, d.bad_sectors),
            ("failing", Some(4), Some(0))
        );
        Ok(())
    }
}
