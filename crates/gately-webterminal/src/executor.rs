//! 终端会话执行器。当前实现 Linux 本机 PTY；SSH/Telnet 在协议层完成前保持明确失败。

use std::io::{self, ErrorKind};

pub(crate) trait Executor: Send {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()>;
    fn close(&mut self);
}

pub(crate) fn unsupported(typ: &str) -> io::Error {
    io::Error::new(
        ErrorKind::Unsupported,
        format!("终端类型 {typ} 的执行器尚未实现"),
    )
}

#[cfg(target_os = "linux")]
mod local {
    use super::*;
    use crate::LocalConfig;
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong, c_void};
    use std::ptr;

    const TIOCSWINSZ: c_ulong = 0x5414;
    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const O_NONBLOCK: c_int = 0x800;
    const POLLIN: i16 = 0x001;
    const POLLOUT: i16 = 0x004;
    const SIGKILL: c_int = 9;
    const WNOHANG: c_int = 1;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    #[link(name = "util")]
    extern "C" {
        fn forkpty(
            amaster: *mut c_int,
            aname: *mut c_char,
            termp: *const c_void,
            winp: *const Winsize,
        ) -> c_int;
    }

    extern "C" {
        fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
        fn chdir(path: *const c_char) -> c_int;
        fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
        fn _exit(status: c_int) -> !;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn close(fd: c_int) -> c_int;
        fn kill(pid: c_int, signal: c_int) -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout_ms: c_int) -> c_int;
    }

    pub(crate) struct LocalExecutor {
        master: c_int,
        pid: c_int,
    }

    impl LocalExecutor {
        pub(crate) fn start(config: &LocalConfig, cols: u16, rows: u16) -> io::Result<Self> {
            let shell = if config.shell.is_empty() {
                std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
            } else {
                config.shell.clone()
            };
            let shell_c = CString::new(shell)
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "shell contains NUL"))?;
            let argv = [shell_c.as_ptr(), ptr::null()];
            let work_dir = CString::new(config.work_dir.as_str())
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "workDir contains NUL"))?;
            let mut env = Vec::new();
            for (name, value) in &config.env {
                let name = CString::new(name.as_str()).map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, "env name contains NUL")
                })?;
                let value = CString::new(value.as_str()).map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, "env value contains NUL")
                })?;
                env.push((name, value));
            }
            let term = CString::new("TERM").expect("static CString");
            let term_value = CString::new("xterm-256color").expect("static CString");

            let size = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let mut master: c_int = -1;
            let pid = unsafe { forkpty(&mut master, ptr::null_mut(), ptr::null(), &size) };
            if pid < 0 {
                return Err(io::Error::last_os_error());
            }
            if pid == 0 {
                unsafe {
                    setenv(term.as_ptr(), term_value.as_ptr(), 1);
                    if !config.work_dir.is_empty() {
                        chdir(work_dir.as_ptr());
                    }
                    for (name, value) in &env {
                        setenv(name.as_ptr(), value.as_ptr(), 1);
                    }
                    execvp(shell_c.as_ptr(), argv.as_ptr());
                    _exit(127);
                }
            }
            unsafe {
                let flags = fcntl(master, F_GETFL);
                if flags >= 0 {
                    fcntl(master, F_SETFL, flags | O_NONBLOCK);
                }
            }
            Ok(Self { master, pid })
        }

        fn wait_ready(&self, events: i16) -> io::Result<()> {
            let mut fd = PollFd {
                fd: self.master,
                events,
                revents: 0,
            };
            let ready = unsafe { poll(&mut fd, 1, 50) };
            if ready < 0 {
                return Err(io::Error::last_os_error());
            }
            if ready == 0 || fd.revents == 0 {
                return Err(io::Error::new(ErrorKind::WouldBlock, "pty not ready"));
            }
            Ok(())
        }
    }

    impl Executor for LocalExecutor {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.wait_ready(POLLIN)?;
            let size = unsafe { read(self.master, buf.as_mut_ptr().cast(), buf.len()) };
            if size < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(size as usize)
        }

        fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            let mut sent = 0;
            while sent < data.len() {
                self.wait_ready(POLLOUT)?;
                let size =
                    unsafe { write(self.master, data[sent..].as_ptr().cast(), data.len() - sent) };
                if size < 0 {
                    return Err(io::Error::last_os_error());
                }
                sent += size as usize;
            }
            Ok(())
        }

        fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
            let size = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            if unsafe { ioctl(self.master, TIOCSWINSZ, &size) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn close(&mut self) {
            if self.master >= 0 {
                unsafe {
                    close(self.master);
                }
                self.master = -1;
            }
            if self.pid > 0 {
                unsafe {
                    kill(self.pid, SIGKILL);
                    let mut status = 0;
                    waitpid(self.pid, &mut status, WNOHANG);
                }
                self.pid = -1;
            }
        }
    }

    impl Drop for LocalExecutor {
        fn drop(&mut self) {
            self.close();
        }
    }

    pub(crate) fn start_local(
        config: &LocalConfig,
        cols: u16,
        rows: u16,
    ) -> io::Result<Box<dyn Executor>> {
        Ok(Box::new(LocalExecutor::start(config, cols, rows)?))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use local::start_local;

#[cfg(not(target_os = "linux"))]
pub(crate) fn start_local(
    _config: &crate::LocalConfig,
    _cols: u16,
    _rows: u16,
) -> io::Result<Box<dyn Executor>> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "当前系统不支持本机 Shell",
    ))
}

pub(crate) fn start(
    typ: &str,
    config: &crate::LocalConfig,
    cols: u16,
    rows: u16,
) -> io::Result<Box<dyn Executor>> {
    match typ {
        crate::TYPE_LOCAL => start_local(config, cols, rows),
        other => Err(unsupported(other)),
    }
}
