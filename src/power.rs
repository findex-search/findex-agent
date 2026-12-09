//! Battery rules for laptops, like the Android app's: background syncing holds while the Device
//! runs on battery (after an unplug grace time), or only once the battery is below a minimum
//! level. The power source is polled every 30 s (Linux `/sys/class/power_supply`, Windows
//! `GetSystemPowerStatus`); Devices without a battery never hold.
//!
//! `unsafe` here (Windows only): the `GetSystemPowerStatus` call.
#![cfg_attr(windows, allow(unsafe_code))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Control;

/// How often the power source is read.
const POLL: Duration = Duration::from_secs(30);

/// The power source right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Power {
    /// Running on battery (no charger).
    pub on_battery: bool,
    /// Charge in percent, when known.
    pub level: Option<u8>,
}

/// When to hold background syncing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// Hold whenever on battery (`--battery-pause`).
    pub only_charging: bool,
    /// Hold on battery below this level (`--battery-min <percent>`).
    pub min_level: Option<u8>,
    /// How long an unplug is ignored before holding (`--battery-grace-minutes`).
    pub grace: Duration,
}

impl Rules {
    /// True when any rule is set.
    #[must_use]
    pub fn any(&self) -> bool {
        self.only_charging || self.min_level.is_some()
    }

    /// Why syncing holds now, if it does. `unplugged_for` is the time since the charger went.
    #[must_use]
    pub fn hold(&self, power: Option<Power>, unplugged_for: Duration) -> Option<String> {
        let p = power.filter(|p| p.on_battery)?;
        if let (Some(min), Some(level)) = (self.min_level, p.level)
            && level < min
        {
            return Some(format!("battery at {level} %, below {min} %"));
        }
        (self.only_charging && unplugged_for >= self.grace).then(|| "on battery".to_owned())
    }
}

/// Reads the power source; None without a battery or when it can't be read.
#[must_use]
pub fn read() -> Option<Power> {
    imp::read()
}

/// Applies the rules to `control` until the process ends.
pub async fn watch(rules: Rules, control: Arc<Control>) {
    let mut unplugged: Option<Instant> = None;
    loop {
        let p = read();
        match p {
            Some(Power {
                on_battery: true, ..
            }) => {
                unplugged.get_or_insert_with(Instant::now);
            }
            _ => unplugged = None,
        }
        let hold = rules.hold(p, unplugged.map_or(Duration::ZERO, |t| t.elapsed()));
        if control.held() != hold {
            if let Some(why) = &hold {
                tracing::info!(reason = %why, "battery rules: holding background sync");
            } else {
                tracing::info!("battery rules: syncing again");
            }
            control.set_held(hold);
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Power;

    fn field(dir: &std::path::Path, name: &str) -> Option<String> {
        Some(
            std::fs::read_to_string(dir.join(name))
                .ok()?
                .trim()
                .to_owned(),
        )
    }

    pub(super) fn read() -> Option<Power> {
        let mut battery = None;
        let mut mains = false;
        for e in std::fs::read_dir("/sys/class/power_supply").ok()?.flatten() {
            let dir = e.path();
            match field(&dir, "type").as_deref() {
                Some("Battery") if field(&dir, "scope").as_deref() != Some("Device") => {
                    let status = field(&dir, "status").unwrap_or_default();
                    let level = field(&dir, "capacity").and_then(|c| c.parse().ok());
                    battery = Some((status, level));
                }
                Some("Mains" | "USB" | "USB_C") => {
                    mains |= field(&dir, "online").as_deref() == Some("1");
                }
                _ => {}
            }
        }
        let (status, level) = battery?;
        Some(super::linux_power(&status, mains, level))
    }
}

/// A Linux battery's state: on battery when it discharges and no charger is online.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_power(status: &str, mains_online: bool, level: Option<u8>) -> Power {
    Power {
        on_battery: status == "Discharging" && !mains_online,
        level,
    }
}

#[cfg(windows)]
mod imp {
    use super::Power;
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    pub(super) fn read() -> Option<Power> {
        let mut s = SYSTEM_POWER_STATUS {
            ACLineStatus: 0,
            BatteryFlag: 0,
            BatteryLifePercent: 0,
            SystemStatusFlag: 0,
            BatteryLifeTime: 0,
            BatteryFullLifeTime: 0,
        };
        // SAFETY: `s` is a valid, writable SYSTEM_POWER_STATUS for the call's duration.
        if unsafe { GetSystemPowerStatus(&raw mut s) } == 0 {
            return None;
        }
        // 128: no system battery; 255: unknown.
        if s.BatteryFlag == 128 || s.BatteryFlag == 255 {
            return None;
        }
        Some(Power {
            on_battery: s.ACLineStatus == 0,
            level: (s.BatteryLifePercent <= 100).then_some(s.BatteryLifePercent),
        })
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    pub(super) fn read() -> Option<super::Power> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRACE: Duration = Duration::from_secs(300);

    fn on_battery(level: u8) -> Power {
        Power {
            on_battery: true,
            level: Some(level),
        }
    }

    #[test]
    fn rules() {
        let pause = Rules {
            only_charging: true,
            min_level: None,
            grace: GRACE,
        };
        assert_eq!(
            pause.hold(Some(on_battery(90)), Duration::from_secs(10)),
            None
        );
        assert!(pause.hold(Some(on_battery(90)), GRACE).is_some());
        assert_eq!(pause.hold(None, GRACE), None, "no battery never holds");
        let plugged = Some(Power {
            on_battery: false,
            level: Some(5),
        });
        let min = Rules {
            only_charging: false,
            min_level: Some(30),
            grace: GRACE,
        };
        assert_eq!(min.hold(plugged, GRACE), None);
        assert_eq!(min.hold(Some(on_battery(31)), GRACE), None);
        assert!(min.hold(Some(on_battery(29)), Duration::ZERO).is_some());
        assert!(
            !Rules {
                min_level: None,
                ..min
            }
            .any()
        );
    }

    #[test]
    fn linux_states() {
        assert!(linux_power("Discharging", false, Some(50)).on_battery);
        assert!(!linux_power("Discharging", true, Some(50)).on_battery);
        assert!(!linux_power("Charging", false, Some(50)).on_battery);
        assert!(!linux_power("Not charging", true, None).on_battery);
    }
}
