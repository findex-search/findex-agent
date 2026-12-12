//! `BitLocker` state of a Windows volume as Volume Properties (`partition.bitlocker.*`), from WMI
//! (`root\CIMV2\Security\MicrosoftVolumeEncryption`, class `Win32_EncryptableVolume`: its
//! `VolumeType` and the methods `GetProtectionStatus`, `GetConversionStatus`,
//! `GetEncryptionMethod`, `GetLockStatus`). The query runs through `PowerShell`'s CIM cmdlets,
//! which need no COM code here; the Agent runs as SYSTEM, which the class requires. The keys
//! are omitted when the volume isn't encryptable or the query fails. The JSON answer is parsed
//! by the pure part, tested on every platform.
#![cfg_attr(not(windows), allow(dead_code))]

use serde_json::Value;

use crate::props::Props;

/// Copies the query answer (`{"Protection":1,"Conversion":1,"Pct":100,"Method":7,"Lock":0,
/// "VolumeType":0}`) into `p`. Unknown codes are reported as numbers in text form.
pub(crate) fn apply(p: &mut Props, v: &Value) {
    let code = |k: &str| v[k].as_u64();
    let Some(protection) = code("Protection") else {
        return; // not encryptable, or the query failed
    };
    p.text(
        "partition.bitlocker.protection",
        match protection {
            0 => "off",
            1 => "on",
            _ => "unknown",
        },
    );
    if let Some(c) = code("Conversion") {
        p.text(
            "partition.bitlocker.conversion",
            &name(
                c,
                &[
                    "fully_decrypted",
                    "fully_encrypted",
                    "encryption_in_progress",
                    "decryption_in_progress",
                    "encryption_paused",
                    "decryption_paused",
                ],
            ),
        );
    }
    if let Some(pct) = code("Pct") {
        p.uint("partition.bitlocker.encrypted_pct", pct);
    }
    if let Some(m) = code("Method") {
        p.text(
            "partition.bitlocker.method",
            &name(
                m,
                &[
                    "none",
                    "aes_128_diffuser",
                    "aes_256_diffuser",
                    "aes_128",
                    "aes_256",
                    "hardware",
                    "xts_aes_128",
                    "xts_aes_256",
                ],
            ),
        );
    }
    if let Some(l) = code("Lock") {
        p.flag("partition.bitlocker.locked", l == 1);
    }
    if let Some(t) = code("VolumeType") {
        p.text(
            "partition.bitlocker.volume_type",
            &name(t, &["os", "fixed_data", "removable_data"]),
        );
    }
}

fn name(code: u64, names: &[&str]) -> String {
    usize::try_from(code)
        .ok()
        .and_then(|i| names.get(i))
        .map_or_else(|| code.to_string(), |s| (*s).to_owned())
}

/// The query for one drive letter (`C:`); prints one JSON object, or nothing when the volume
/// isn't encryptable.
fn script(letter: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop';\
         $v=Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption \
         -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='{letter}'\";\
         if($v){{$p=Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus;\
         $c=Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus;\
         $m=Invoke-CimMethod -InputObject $v -MethodName GetEncryptionMethod;\
         $l=Invoke-CimMethod -InputObject $v -MethodName GetLockStatus;\
         [pscustomobject]@{{Protection=$p.ProtectionStatus;Conversion=$c.ConversionStatus;\
         Pct=$c.EncryptionPercentage;Method=$m.EncryptionMethod;Lock=$l.LockStatus;\
         VolumeType=$v.VolumeType}}|ConvertTo-Json -Compress}}"
    )
}

/// Fills `partition.bitlocker.*` for the volume with drive letter `letter` (`C:`). Waits at
/// most 30 s for WMI; on any failure the keys are left out.
#[cfg(windows)]
pub(crate) fn fill(p: &mut Props, letter: &str) {
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// `CREATE_NO_WINDOW`: no console window may flash up on the desktop.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if letter.len() != 2 || !letter.ends_with(':') {
        return;
    }
    let child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script(letter)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let Ok(mut child) = child else {
        return;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
    let Ok(out) = child.wait_with_output() else {
        return;
    };
    if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
        apply(p, &v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use findex_proto::v1::property_value::Kind;

    #[test]
    fn encrypted_os_volume() {
        let v: Value = serde_json::from_str(
            r#"{"Protection":1,"Conversion":1,"Pct":100,"Method":7,"Lock":0,"VolumeType":0}"#,
        )
        .unwrap_or_default();
        let mut p = Props::default();
        apply(&mut p, &v);
        assert_eq!(p.get_text("partition.bitlocker.protection"), Some("on"));
        assert_eq!(
            p.get_text("partition.bitlocker.conversion"),
            Some("fully_encrypted")
        );
        assert_eq!(p.get_int("partition.bitlocker.encrypted_pct"), Some(100));
        assert_eq!(
            p.get_text("partition.bitlocker.method"),
            Some("xts_aes_256")
        );
        assert!(matches!(
            p.get("partition.bitlocker.locked"),
            Some(Kind::Flag(false))
        ));
        assert_eq!(p.get_text("partition.bitlocker.volume_type"), Some("os"));
    }

    #[test]
    fn missing_or_odd_answers() {
        let mut p = Props::default();
        apply(&mut p, &Value::Null);
        assert!(!p.has("partition.bitlocker.protection"));
        let v: Value = serde_json::from_str(r#"{"Protection":2,"Method":42}"#).unwrap_or_default();
        apply(&mut p, &v);
        assert_eq!(
            p.get_text("partition.bitlocker.protection"),
            Some("unknown")
        );
        assert_eq!(p.get_text("partition.bitlocker.method"), Some("42"));
        assert!(script("D:").contains("DriveLetter='D:'"));
    }
}
