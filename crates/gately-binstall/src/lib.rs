use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Installer {
    bin_dir: PathBuf,
}

impl Installer {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            bin_dir: config_dir.join("bin"),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.bin_dir.join(name)
    }

    /// 调用方负责计算 SHA-256；这里只做固定的十六进制比较与原子落盘。
    pub fn install_verified(
        &self,
        name: &str,
        bytes: &[u8],
        actual_sha256_hex: &str,
        expected_sha256_hex: &str,
    ) -> Result<PathBuf, String> {
        if !verify_digest(actual_sha256_hex, expected_sha256_hex) {
            return Err(format!("sha256 mismatch for {name}"));
        }
        fs::create_dir_all(&self.bin_dir).map_err(io_err)?;
        let path = self.path(name);
        let tmp = self.bin_dir.join(format!("{name}.tmp"));
        {
            let mut f = fs::File::create(&tmp).map_err(io_err)?;
            f.write_all(bytes).map_err(io_err)?;
            f.flush().map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
        }
        make_executable(&tmp);
        if path.exists() {
            let backup = self.bin_dir.join(format!("{name}.old"));
            let _ = fs::remove_file(&backup);
            fs::rename(&path, &backup).map_err(io_err)?;
        }
        fs::rename(&tmp, &path).map_err(io_err)?;
        Ok(path)
    }

    pub fn rollback(&self, name: &str) -> Result<bool, String> {
        let path = self.path(name);
        let backup = self.bin_dir.join(format!("{name}.old"));
        if !backup.exists() {
            return Ok(false);
        }
        let _ = fs::remove_file(&path);
        fs::rename(&backup, &path).map_err(io_err)?;
        Ok(true)
    }
}

pub fn verify_digest(actual: &str, expected: &str) -> bool {
    actual.eq_ignore_ascii_case(expected)
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn io_err(e: io::Error) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::{verify_digest, Installer};
    use std::fs;

    #[test]
    fn compares_digest_case_insensitively() {
        assert!(verify_digest("ABC123", "abc123"));
        assert!(!verify_digest("abc123", "def456"));
    }

    #[test]
    fn install_and_rollback() {
        let dir = std::env::temp_dir().join(format!("gately-binstall-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let installer = Installer::new(&dir);
        let digest = "abc";
        assert!(installer
            .install_verified("demo", b"v1", "wrong", digest)
            .is_err());
        installer
            .install_verified("demo", b"v1", digest, digest)
            .unwrap();
        installer
            .install_verified("demo", b"v2", digest, digest)
            .unwrap();
        assert_eq!(fs::read(installer.path("demo")).unwrap(), b"v2");
        assert!(installer.rollback("demo").unwrap());
        assert_eq!(fs::read(installer.path("demo")).unwrap(), b"v1");
        let _ = fs::remove_dir_all(&dir);
    }
}
