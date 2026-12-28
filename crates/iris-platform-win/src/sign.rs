//! who signed a program, checked by windows itself. a name or a folder can be
//! borrowed; a signature that verifies against the file's own bytes cannot

use windows::core::{HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CERT_E_REVOCATION_FAILURE, CRYPT_E_NO_REVOCATION_CHECK, CRYPT_E_REVOCATION_OFFLINE, HWND, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// the name on the certificate that signed `path`, when windows accepts the
/// signature and the file still matches it. reads the whole file, so callers
/// cache the answer. a certificate windows already knows to be revoked counts
/// for nothing. it is not asked to look that up, since that needs the network,
/// which may be the very thing being decided
pub fn signer(path: &str) -> Option<String> {
    match verify(path, WTD_REVOKE_WHOLECHAIN) {
        Ok(name) => name,
        // nothing is cached about this certificate, or the cache is out of date
        Err(CRYPT_E_NO_REVOCATION_CHECK | CRYPT_E_REVOCATION_OFFLINE | CERT_E_REVOCATION_FAILURE) => {
            verify(path, WTD_REVOKE_NONE).ok().flatten()
        }
        Err(_) => None,
    }
}

fn verify(path: &str, revocation: WINTRUST_DATA_REVOCATION_CHECKS) -> Result<Option<String>, HRESULT> {
    let file_path = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(file_path.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: revocation,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
            | WTD_DISABLE_MD2_MD4
            | match revocation {
                WTD_REVOKE_NONE => WTD_REVOCATION_CHECK_NONE,
                _ => WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            },
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        // no window: an invalid handle keeps every prompt off
        let window = HWND(INVALID_HANDLE_VALUE.0);
        let answer = HRESULT(WinVerifyTrust(window, &mut action, (&raw mut data).cast()));
        let name = answer.is_ok().then(|| signer_name(&data));
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, (&raw mut data).cast());
        name.ok_or(answer)
    }
}

unsafe fn signer_name(data: &WINTRUST_DATA) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
    if signer.is_null() {
        return None;
    }
    let cert = WTHelperGetProvCertFromChain(signer, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return None;
    }
    display_name((*cert).pCert)
}

unsafe fn display_name(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut buffer = [0u16; 256];
    let len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buffer)) as usize;
    // the count includes the terminator, and an unnamed certificate gives only that
    let name = String::from_utf16_lossy(buffer.get(..len.checked_sub(1)?)?);
    (!name.trim().is_empty()).then_some(name)
}

/// the file name a program was built with, from its version resource, which its
/// signature covers. renaming the file does not change it
pub fn original_name(path: &str) -> Option<String> {
    let path = wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(path.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut block = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(path.as_ptr()), None, size, block.as_mut_ptr().cast()).ok()?;
        let query = |key: &str| {
            let key = wide(key);
            let mut value = std::ptr::null_mut();
            let mut len = 0u32;
            let found = VerQueryValueW(block.as_ptr().cast(), PCWSTR(key.as_ptr()), &mut value, &mut len).as_bool();
            (found && !value.is_null() && len > 0).then_some((value, len))
        };
        // each entry is a language and a code page, which name its string table
        let (table, len) = query(r"\VarFileInfo\Translation")?;
        let languages = std::slice::from_raw_parts(table.cast::<[u16; 2]>(), len as usize / 4);
        languages.iter().find_map(|[language, codepage]| {
            let key = format!(r"\StringFileInfo\{language:04x}{codepage:04x}\OriginalFilename");
            let (text, _) = query(&key)?;
            PWSTR(text.cast()).to_string().ok().filter(|name| !name.trim().is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsigned_or_missing_file_has_no_signer() {
        let own = std::env::current_exe().unwrap();
        assert_eq!(signer(&own.to_string_lossy()), None);
        assert_eq!(signer(r"c:\nowhere\missing.exe"), None);
        assert_eq!(original_name(r"c:\nowhere\missing.exe"), None);
    }

    #[test]
    #[ignore = "needs a program with an embedded signature; the ci image has one"]
    fn a_signature_counts_only_while_the_file_still_matches_it() {
        let signed = r"c:\program files\powershell\7\pwsh.exe";
        assert_eq!(signer(signed).as_deref(), Some("Microsoft Corporation"));
        let mut bytes = std::fs::read(signed).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        let altered = std::env::temp_dir().join(format!("iris-sign-{}.exe", std::process::id()));
        std::fs::write(&altered, bytes).unwrap();
        let answer = signer(&altered.to_string_lossy());
        std::fs::remove_file(&altered).unwrap();
        assert_eq!(answer, None);
    }

    #[test]
    fn a_program_is_named_by_the_file_it_was_built_as() {
        let cmd = format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap());
        assert!(original_name(&cmd).unwrap().to_lowercase().starts_with("cmd.exe"));
    }
}
