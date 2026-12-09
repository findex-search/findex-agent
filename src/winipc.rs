//! Named pipe creation with an explicit ACL for the control channel ([`crate::ipc`]). The only
//! `unsafe` here: building the security descriptor and handing it to the pipe constructor.
#![allow(unsafe_code)]

use std::ffi::c_void;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

/// SYSTEM and Administrators: full access; interactive users: read and write. Nobody else
/// (no network logons, no services running as other accounts).
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// A security descriptor from [`SDDL`], freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from ConvertStringSecurityDescriptorToSecurityDescriptorW,
        // which documents LocalFree as its release function; it is freed exactly once.
        unsafe {
            LocalFree(self.0.cast());
        }
    }
}

fn descriptor() -> std::io::Result<Descriptor> {
    let sddl: Vec<u16> = SDDL.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and outlives the call; `sd` is a valid out pointer; the
    // size out parameter is optional (null).
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Descriptor(sd))
}

/// One pipe instance; `first` also refuses to open when another process already owns the name.
pub(crate) fn create(name: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    let sd = descriptor()?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: `attrs` points to a valid SECURITY_ATTRIBUTES whose descriptor (`sd`) stays alive
    // until after the call; the pipe copies it.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                std::ptr::from_mut(&mut attrs).cast::<c_void>(),
            )
    }
}
