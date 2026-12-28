//! self-install of the engine as an auto-start Windows service, so it runs in
//! the background with no console window and comes up on boot. invoked by the
//! installer (and available as `iris-engine --install` / `--uninstall`).

use std::ffi::{c_void, OsStr};
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use windows::core::{BOOL, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_STATUS,
    SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
};

pub const SERVICE_NAME: &str = "IrisEngine";
const DISPLAY_NAME: &str = "Iris Engine";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(once(0)).collect()
}

pub fn install() -> anyhow::Result<()> {
    let exe = secure_service_exe()?;
    let bin_path = wide(&format!("\"{}\"", exe.display()));
    let name = wide(SERVICE_NAME);
    let dependencies = wide("BFE\0");
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
        // reuse an existing registration (a reinstall or upgrade) by repointing
        // it at this binary; only create it fresh when it is not there yet, so
        // installing over a prior version does not fail with SERVICE_EXISTS
        let svc = match OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(existing) => {
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_path.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR(dependencies.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(wide(DISPLAY_NAME).as_ptr()),
                )?;
                existing
            }
            Err(_) => CreateServiceW(
                scm,
                PCWSTR(name.as_ptr()),
                PCWSTR(wide(DISPLAY_NAME).as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(bin_path.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR(dependencies.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
            )?,
        };
        configure_recovery(svc);
        if let Err(error) = StartServiceW(svc, None) {
            if error.code() != HRESULT::from_win32(ERROR_SERVICE_ALREADY_RUNNING.0) {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
                return Err(error.into());
            }
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    tracing::info!("service '{SERVICE_NAME}' installed and started");
    Ok(())
}

fn secure_service_exe() -> anyhow::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    if program_files().iter().any(|root| exe.starts_with(root)) {
        return Ok(exe);
    }
    anyhow::bail!(
        "refusing to register a SYSTEM service from a user-writable path; install Iris per-machine first"
    )
}

/// the folders only administrators can write programs to, from windows itself: an
/// elevated run inherits its environment from whoever started it, so
/// `%ProgramFiles%` can name any folder
fn program_files() -> Vec<std::path::PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
        .iter()
        .filter_map(|folder| unsafe {
            let path = SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT, None).ok()?;
            let text = path.to_string();
            CoTaskMemFree(Some(path.0.cast()));
            std::path::PathBuf::from(text.ok()?).canonicalize().ok()
        })
        .collect()
}

/// tell the SCM to restart the engine on failure (5s, 10s, then 30s backoff,
/// counter reset after a day of health) and to treat our non-zero error exit as
/// a failure, not only a hard process crash. best effort: a monitor that will
/// not auto-restart is worse than one whose recovery config did not take, so a
/// failure here never blocks the install.
unsafe fn configure_recovery(svc: SC_HANDLE) {
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let _ = ChangeServiceConfig2W(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        Some(&failure_actions as *const _ as *const c_void),
    );
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: BOOL(1),
    };
    let _ = ChangeServiceConfig2W(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        Some(&flag as *const _ as *const c_void),
    );
}

/// remove everything iris put on the system. the firewall is cleared whatever
/// happens to the service, so a half-finished uninstall can be run again
pub fn uninstall() -> anyhow::Result<()> {
    let service = delete_service();
    // the engine's filters are persistent so a crash fails closed; with the
    // engine gone for good they would block the machine forever
    clear_firewall_state()?;
    service?;
    tracing::info!("service '{SERVICE_NAME}' removed");
    Ok(())
}

fn delete_service() -> anyhow::Result<()> {
    with_service(|svc| {
        stop_and_wait(svc);
        match unsafe { DeleteService(svc) } {
            Err(error) if error.code() != HRESULT::from_win32(ERROR_SERVICE_MARKED_FOR_DELETE.0) => Err(error.into()),
            _ => Ok(()),
        }
    })
}

/// recovery for a machine the firewall has locked out: stop the engine if it is
/// installed, then remove every iris filter and upload cap. the service stays
/// registered, so the next start or boot enforces the saved rules again
pub fn clear_firewall() -> anyhow::Result<()> {
    let stopped = with_service(|svc| {
        stop_and_wait(svc);
        Ok(())
    });
    clear_firewall_state()?;
    stopped
}

/// run `act` on the engine's service, doing nothing when it is not registered
fn with_service(act: impl FnOnce(SC_HANDLE) -> anyhow::Result<()>) -> anyhow::Result<()> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
        let result = match OpenServiceW(scm, PCWSTR(wide(SERVICE_NAME).as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(svc) => {
                let result = act(svc);
                let _ = CloseServiceHandle(svc);
                result
            }
            Err(error) if error.code() == HRESULT::from_win32(ERROR_SERVICE_DOES_NOT_EXIST.0) => Ok(()),
            Err(error) => Err(error.into()),
        };
        let _ = CloseServiceHandle(scm);
        result
    }
}

/// every part runs even when an earlier one fails, so a stuck driver or a
/// broken powershell never leaves the filters behind
fn clear_firewall_state() -> anyhow::Result<()> {
    let filters = crate::platform::Wfp::open().and_then(|mut wfp| wfp.remove_everything());
    let caps = crate::caps::clear_all();
    crate::platform::divert::stop_driver();
    filters?;
    caps?;
    tracing::info!("iris filters and caps removed");
    Ok(())
}

/// set windows firewall's default outbound action back to allow on each
/// profile that blocks, so iris's rules decide outbound traffic. a block that
/// group policy sets would come back at the next policy refresh, so it is
/// left alone and reported
pub fn reset_outbound() -> anyhow::Result<()> {
    let (local, policy) = outbound_targets(&crate::platform::outbound_blocks());
    if !local.is_empty() {
        crate::caps::powershell(
            "$ErrorActionPreference = 'Stop'; \
             Set-NetFirewallProfile -Name ($env:IRIS_PROFILES -split ',') -DefaultOutboundAction Allow -PolicyStore PersistentStore",
            &[("IRIS_PROFILES", local.join(","))],
        )?;
        tracing::info!("windows firewall now allows outbound by default on {}", local.join(", "));
    }
    anyhow::ensure!(
        policy.is_empty(),
        "group policy blocks outbound connections on the {} profile, so only whoever manages that policy can change it",
        policy.join(" and ")
    );
    Ok(())
}

/// the profiles a local change can lift, by their powershell names, and the
/// ones group policy holds
fn outbound_targets(blocks: &[crate::platform::OutboundBlock]) -> (Vec<&'static str>, Vec<&'static str>) {
    let (policy, local): (Vec<_>, Vec<_>) = blocks.iter().partition(|block| block.by_policy);
    let name = |block: &crate::platform::OutboundBlock| match block.profile {
        "domain" => "Domain",
        "private" => "Private",
        _ => "Public",
    };
    (local.into_iter().map(name).collect(), policy.into_iter().map(|block| block.profile).collect())
}

/// ask the engine to stop and give it a bounded time to exit, so its own
/// shutdown cannot race the cleanup that follows
fn stop_and_wait(svc: SC_HANDLE) {
    let mut status = SERVICE_STATUS::default();
    unsafe {
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        for _ in 0..300 {
            if QueryServiceStatus(svc, &mut status).is_err() || status.dwCurrentState == SERVICE_STOPPED {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    tracing::warn!("service '{SERVICE_NAME}' did not stop within 30s");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfe_dependency_is_a_double_null_terminated_multistring() {
        let dependencies = wide("BFE\0");
        assert_eq!(&dependencies[..3], &[b'B' as u16, b'F' as u16, b'E' as u16]);
        assert_eq!(&dependencies[3..], &[0, 0]);
    }

    #[test]
    fn only_profiles_without_a_policy_block_are_reset() {
        use crate::platform::OutboundBlock;
        let blocks = [
            OutboundBlock { profile: "domain", by_policy: true },
            OutboundBlock { profile: "private", by_policy: false },
            OutboundBlock { profile: "public", by_policy: false },
        ];
        assert_eq!(outbound_targets(&blocks), (vec!["Private", "Public"], vec!["domain"]));
        assert_eq!(outbound_targets(&[]), (vec![], vec![]));
    }
}
