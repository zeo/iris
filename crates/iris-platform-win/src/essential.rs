//! the windows components a machine cannot stay online without. matched by
//! their full path in the real system directory, so a file that only borrows
//! one of the names gets no trust from it

use std::sync::OnceLock;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

/// how the kernel's own traffic is named; it has no image file
pub const KERNEL: &str = "system";

/// svchost resolves names, leases addresses and syncs the clock; lsass signs
/// in to domains and checks certificates
const NAMES: [&str; 2] = ["svchost.exe", "lsass.exe"];

pub fn paths() -> Vec<String> {
    static PATHS: OnceLock<Vec<String>> = OnceLock::new();
    PATHS
        .get_or_init(|| {
            let mut buffer = [0u16; 260];
            let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
            let system = String::from_utf16_lossy(buffer.get(..len).unwrap_or_default()).to_lowercase();
            let files = NAMES.iter().filter(|_| !system.is_empty()).map(|name| format!(r"{system}\{name}"));
            files.chain([KERNEL.to_owned()]).collect()
        })
        .clone()
}

/// whether blocking `path` would take the whole machine offline
pub fn is_essential(path: &str) -> bool {
    paths().iter().any(|essential| essential.eq_ignore_ascii_case(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_real_system_files_count() {
        let system = paths()[0].trim_end_matches(r"\svchost.exe").to_owned();
        assert!(is_essential(&format!(r"{system}\svchost.exe")));
        assert!(is_essential("System"));
        for fake in [r"c:\users\x\svchost.exe", "svchost.exe", r"c:\temp\system", r"c:\windows\syswow64\svchost.exe"] {
            assert!(!is_essential(fake), "{fake}");
        }
    }
}
