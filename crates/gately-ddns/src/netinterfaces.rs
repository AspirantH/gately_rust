//! 与 Go `ipsource.ListInterfaces()` 对应的网卡列表。
//!
//! Unix/Linux 通过 libc `getifaddrs` 读取启用网卡及地址，不执行外部命令；
//! Windows 暂不实现枚举，按本阶段约定返回空数组。

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub addrs: Vec<String>,
}

#[cfg(unix)]
pub fn list() -> Result<Vec<InterfaceInfo>, String> {
    use std::ffi::CStr;

    struct IfAddrs(*mut libc::ifaddrs);

    impl Drop for IfAddrs {
        fn drop(&mut self) {
            // SAFETY: head 由成功的 getifaddrs 分配，且此处只释放一次。
            unsafe { libc::freeifaddrs(self.0) }
        }
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs 写入我们提供的指针，失败时不会分配链表。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let _guard = IfAddrs(head);

    let mut interfaces: Vec<InterfaceInfo> = Vec::new();
    let mut current = head;
    // SAFETY: head 是 getifaddrs 返回的以 null 结尾的链表。
    while !current.is_null() {
        // SAFETY: current 非 null 且由 getifaddrs 分配。
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
            // SAFETY: ifa_name 是 getifaddrs 写入的以 NUL 结尾的字符串。
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let is_up = (entry.ifa_flags as u64) & (libc::IFF_UP as u64) != 0;
            if !name.is_empty() && is_up {
                // SAFETY: ifa_addr 指向 getifaddrs 写入的 sockaddr。
                let family = unsafe { (*entry.ifa_addr).sa_family as i32 };
                if let Some(addr) = format_ip(entry.ifa_addr, entry.ifa_netmask, family) {
                    if let Some(info) = interfaces.iter_mut().find(|info| info.name == name) {
                        if !info.addrs.contains(&addr) {
                            info.addrs.push(addr);
                        }
                    } else {
                        interfaces.push(InterfaceInfo {
                            name,
                            addrs: vec![addr],
                        });
                    }
                }
            }
        }
        current = entry.ifa_next;
    }
    Ok(interfaces)
}

#[cfg(unix)]
fn format_ip(
    sockaddr: *const libc::sockaddr,
    netmask: *const libc::sockaddr,
    family: i32,
) -> Option<String> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    if family == libc::AF_INET {
        // SAFETY: family 为 AF_INET，sockaddr 实际指向 sockaddr_in。
        let addr = unsafe { &*(sockaddr as *const libc::sockaddr_in) };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!(addr.sin_addr) as *const u8,
                std::mem::size_of::<libc::in_addr>(),
            )
        };
        if bytes.len() != 4 || bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        let prefix = mask_prefix(netmask, family, 32);
        Some(format!("{ip}/{prefix}"))
    } else if family == libc::AF_INET6 {
        // SAFETY: family 为 AF_INET6，sockaddr 实际指向 sockaddr_in6。
        let addr = unsafe { &*(sockaddr as *const libc::sockaddr_in6) };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!(addr.sin6_addr) as *const u8,
                std::mem::size_of::<libc::in6_addr>(),
            )
        };
        if bytes.len() != 16 || bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        let mut octets = [0u8; 16];
        octets.copy_from_slice(bytes);
        let ip = Ipv6Addr::from(octets);
        let prefix = mask_prefix(netmask, family, 128);
        Some(format!("{ip}/{prefix}"))
    } else {
        None
    }
}

#[cfg(unix)]
fn mask_prefix(mask: *const libc::sockaddr, family: i32, max: u8) -> u8 {
    if mask.is_null() {
        return max;
    }
    // SAFETY: mask 非 null，且由 getifaddrs 分配。
    if unsafe { (*mask).sa_family as i32 } != family {
        return max;
    }
    if family == libc::AF_INET {
        // SAFETY: family 为 AF_INET，mask 实际指向 sockaddr_in。
        let addr = unsafe { &*(mask as *const libc::sockaddr_in) };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!(addr.sin_addr) as *const u8,
                std::mem::size_of::<libc::in_addr>(),
            )
        };
        bytes.iter().map(|byte| byte.count_ones() as u8).sum()
    } else {
        // SAFETY: family 为 AF_INET6，mask 实际指向 sockaddr_in6。
        let addr = unsafe { &*(mask as *const libc::sockaddr_in6) };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!(addr.sin6_addr) as *const u8,
                std::mem::size_of::<libc::in6_addr>(),
            )
        };
        bytes.iter().map(|byte| byte.count_ones() as u8).sum()
    }
}

#[cfg(not(unix))]
pub fn list() -> Result<Vec<InterfaceInfo>, String> {
    // Windows 版本暂不枚举本机网卡：本阶段不引入平台专用网络 API，也不调用外部命令。
    // 返回空数组与 Go 演示模式的静态示例不同，但不会泄露宿主机地址。
    Ok(Vec::new())
}
