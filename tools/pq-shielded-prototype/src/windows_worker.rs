//! Start a capability-free AppContainer before accepting a witness.
use std::{
    io,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Isolation::*, *},
    System::{Console::*, JobObjects::*, Threading::*},
};

pub fn contained() -> io::Result<bool> {
    // SAFETY: query the current token into a DWORD and release the owned handle.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut value = 0u32;
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut value as *mut u32).cast(),
            4,
            &mut len,
        );
        CloseHandle(token);
        if ok == 0 || len != 4 {
            return Err(io::Error::other("token query failed"));
        }
        Ok(value != 0)
    }
}

pub fn launch(mode: &str) -> io::Result<()> {
    let path: Vec<u16> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut args: Vec<u16> = format!("spend-membership {mode}")
        .encode_utf16()
        .chain([0])
        .collect();
    struct Profile(Vec<u16>);
    impl Drop for Profile {
        fn drop(&mut self) {
            // SAFETY: only the unique profile created by this process.
            unsafe {
                DeleteAppContainerProfile(self.0.as_ptr());
            }
        }
    }
    let name: Vec<u16> = format!(
        "Monario.Proof.{:032x}",
        getrandom::u64().map_err(|_| io::Error::other("entropy unavailable"))?
    )
    .encode_utf16()
    .chain([0])
    .collect();
    // SAFETY: all buffers, handle arrays and capability data live through
    // CreateProcessW. This single-use launcher exits after the child.
    unsafe {
        // Keep this unnamed handle until launcher exit. Killing the launcher
        // must also close the proof process and its inherited pipes.
        let job = CreateJobObjectW(null(), null());
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if job.is_null()
            || SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            || AssignProcessToJobObject(job, GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut caps = SECURITY_CAPABILITIES::default();
        if CreateAppContainerProfile(
            name.as_ptr(),
            name.as_ptr(),
            name.as_ptr(),
            null(),
            0,
            &mut caps.AppContainerSid,
        ) < 0
        {
            return Err(io::Error::other("sandbox SID unavailable"));
        }
        let _profile = Profile(name);
        let mut size = 0;
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = buf.as_mut_ptr().cast();
        let handles = [
            GetStdHandle(STD_INPUT_HANDLE),
            GetStdHandle(STD_OUTPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
        ];
        for handle in handles {
            if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if InitializeProcThreadAttributeList(list, 2, 0, &mut size) == 0
            || UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&caps as *const SECURITY_CAPABILITIES).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            ) == 0
            || UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                null_mut(),
                null(),
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        [
            si.StartupInfo.hStdInput,
            si.StartupInfo.hStdOutput,
            si.StartupInfo.hStdError,
        ] = handles;
        si.lpAttributeList = list;
        let mut pi = PROCESS_INFORMATION::default();
        if CreateProcessW(
            path.as_ptr(),
            args.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            null(),
            null(),
            &si.StartupInfo,
            &mut pi,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        DeleteProcThreadAttributeList(list);
        FreeSid(caps.AppContainerSid);
        CloseHandle(pi.hThread);
        let mut code = 1;
        if WaitForSingleObject(pi.hProcess, 55000) != WAIT_OBJECT_0 {
            TerminateProcess(pi.hProcess, 1);
        } else if GetExitCodeProcess(pi.hProcess, &mut code) == 0 {
            return Err(io::Error::last_os_error());
        }
        CloseHandle(pi.hProcess);
        if code != 0 {
            return Err(io::Error::other(format!("sandbox exit {code:x}")));
        }
    }
    Ok(())
}
