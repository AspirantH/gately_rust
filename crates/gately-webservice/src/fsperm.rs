//! 对应 Go `internal/fsperm/protect.go` 的纯路径等价部分。
//!
//! Go 侧在 `config.Open` 时把配置目录登记为受保护目录；这里提供同样的登记入口 `protect`，
//! 并在尚未显式登记时按 `GATELY_CONFIG_DIR`（缺省 `data`，与 `gately_rust/src/main.rs` 一致）
//! 兜底，保证保存期校验在库被直接调用时仍有保护。符号链接与同一文件系统对象通过
//! `std::fs::canonicalize` 判定；无法解析时保守拒绝。
//!
//! 暴露的 API 比当前保存期校验所需更完整，供后续静态服务/文件服务接线复用。
#![allow(dead_code)]

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

static PROTECTED: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();

fn protected_dirs() -> MutexGuard<'static, Vec<PathBuf>> {
    let lock = PROTECTED.get_or_init(|| {
        let mut dirs = Vec::new();
        if let Some(dir) = default_config_dir() {
            dirs.push(dir);
        }
        Mutex::new(dirs)
    });
    lock.lock().unwrap_or_else(|e| e.into_inner())
}

/// 与 `gately_rust/src/main.rs` 的默认配置目录保持一致。
fn default_config_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("GATELY_CONFIG_DIR").unwrap_or_else(|| OsString::from("data"));
    abs_clean(&raw.to_string_lossy())
}

/// 把 dir 登记为受保护目录；相对路径按当前工作目录转为绝对路径，重复登记只保留一份。
pub fn protect(dir: &str) {
    let Some(abs) = abs_clean(dir) else {
        return;
    };
    let mut dirs = protected_dirs();
    if !dirs.contains(&abs) {
        dirs.push(abs);
    }
}

/// 返回与 path 重叠（相同、位于其中或包含它）的受保护目录，没有时返回 None。
pub fn protected(path: &Path) -> Option<PathBuf> {
    protected_dirs()
        .iter()
        .find(|dir| overlap(dir, path))
        .cloned()
}

/// 返回等于 path 或包含 path 的受保护目录（即 path 就是受保护目录或位于其中）。
pub fn inside(path: &Path) -> Option<PathBuf> {
    protected_dirs()
        .iter()
        .find(|dir| inside_of(dir, path))
        .cloned()
}

/// 返回位于 path 之内（不等于 path）的受保护目录：path 作为共享目录时，这棵子树需要屏蔽。
pub fn contains(path: &Path) -> Option<PathBuf> {
    protected_dirs()
        .iter()
        .find(|dir| inside_of(path, dir) && !inside_of(dir, path))
        .cloned()
}

/// 保存配置时校验将要对外提供的目录：path 就是受保护目录或位于其中时返回错误。
/// 包含受保护目录的 path 可以使用，提供服务时由 Guard 屏蔽其中的受保护目录。
pub fn check_exposable(path: &str) -> Result<(), String> {
    let Some(abs) = abs_clean(path) else {
        return Err(exposable_error(path));
    };
    // 目录存在但无法解析（权限、符号链接环等）时保守拒绝，避免绕过符号链接判定。
    if abs.exists() && std::fs::canonicalize(&abs).is_err() {
        return Err(exposable_error(path));
    }
    if inside(&abs).is_some() {
        return Err(exposable_error(path));
    }
    Ok(())
}

fn exposable_error(path: &str) -> String {
    format!("目录 {path} 不能使用：它是 Gately 的配置目录或位于配置目录内，配置目录保存着登录密钥")
}

/// 把目录整个交给外部程序的功能使用：与受保护目录重叠（含包含关系）时返回错误。
pub fn check_whole_dir(path: &str) -> Result<(), String> {
    let Some(abs) = abs_clean(path) else {
        return Ok(());
    };
    if let Some(dir) = protected(&abs) {
        return Err(whole_dir_error(path, &dir));
    }
    Ok(())
}

/// 与 `check_whole_dir` 相同，但只按路径文本比较、不访问文件系统。
pub fn check_whole_dir_lexical(path: &str) -> Result<(), String> {
    let Some(abs) = abs_clean(path) else {
        return Ok(());
    };
    for dir in protected_dirs().iter() {
        if lexical_within(dir, &abs) || lexical_within(&abs, dir) {
            return Err(whole_dir_error(path, dir));
        }
    }
    Ok(())
}

fn whole_dir_error(path: &str, dir: &Path) -> String {
    format!("目录 {path} 不能使用：它与 Gately 的配置目录 {} 重叠，这里的目录由外部程序直接读取，无法隐藏其中的配置目录，请改用不包含配置目录的目录", dir.display())
}

/// 判断两个目录是否重叠：相同，或其中一个位于另一个之内。
pub fn overlap(a: &Path, b: &Path) -> bool {
    inside_of(a, b) || inside_of(b, a)
}

/// 判断 p 是否等于 dir 或位于 dir 之内；依次按规范化路径、解析符号链接后的路径比较。
fn inside_of(dir: &Path, p: &Path) -> bool {
    if lexical_within(dir, p) {
        return true;
    }
    let real_dir = resolve(dir);
    let real_p = resolve(p);
    lexical_within(&real_dir, &real_p)
}

/// 返回规范化的绝对路径，无法转换时返回 None。
fn abs_clean(p: &str) -> Option<PathBuf> {
    if p.is_empty() {
        return None;
    }
    let path = Path::new(p);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    Some(normalize(&abs))
}

/// 与 Go `filepath.Clean` 一致的 `.` / `..` 折叠。
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn fold(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        text.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        text
    }
}

/// 只按路径文本判断 child 是否等于 parent 或位于其中（Windows 下忽略大小写）。
fn lexical_within(parent: &Path, child: &Path) -> bool {
    let parent = fold(parent);
    let child = fold(child);
    within(&parent, &child)
}

fn within(parent: &str, child: &str) -> bool {
    if parent == child {
        return true;
    }
    let sep = std::path::MAIN_SEPARATOR;
    let parent = if parent.ends_with(sep) {
        parent.to_owned()
    } else {
        format!("{parent}{sep}")
    };
    child.starts_with(&parent)
}

/// 解析路径中的符号链接；末尾几级还不存在时解析存在的上级目录再拼回剩余部分。
fn resolve(p: &Path) -> PathBuf {
    let mut cur = p.to_path_buf();
    let mut rest: Vec<OsString> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&cur) {
            let mut out = real;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(parent) = cur.parent() else {
            return p.to_path_buf();
        };
        if parent == cur {
            return p.to_path_buf();
        }
        if let Some(name) = cur.file_name() {
            rest.push(name.to_os_string());
        }
        cur = parent.to_path_buf();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_within_and_case_fold() {
        let parent = Path::new(if cfg!(windows) {
            "C:\\Gately"
        } else {
            "/gately"
        });
        let child = Path::new(if cfg!(windows) {
            "C:\\Gately\\history"
        } else {
            "/gately/history"
        });
        assert!(lexical_within(parent, child));
        assert!(!lexical_within(child, parent));
        let sibling = Path::new(if cfg!(windows) {
            "C:\\Gately2\\history"
        } else {
            "/gately2/history"
        });
        assert!(!lexical_within(parent, sibling));
        if cfg!(windows) {
            assert!(lexical_within(parent, Path::new("c:\\gately\\HISTORY")));
        }
    }

    #[test]
    fn check_exposable_rejects_config_inside() {
        let base = std::env::temp_dir().join(format!("gately-fsperm-{}", std::process::id()));
        let conf = base.join("conf");
        std::fs::create_dir_all(&conf).unwrap();
        protect(&conf.to_string_lossy());
        assert!(inside(&conf).is_some());
        let inside_dir = conf.join("history");
        assert!(inside(&inside_dir).is_some());
        let outside = base.join("site");
        assert!(inside(&outside).is_none());
        // 包含配置目录的目录允许保存（服务层再屏蔽子树）。
        assert!(check_exposable(&base.to_string_lossy()).is_ok());
        let err = check_exposable(&conf.to_string_lossy()).unwrap_err();
        assert!(err.contains("配置目录"), "{err}");
        std::fs::remove_dir_all(&base).ok();
    }
}
