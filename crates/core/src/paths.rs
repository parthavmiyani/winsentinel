//! Path normalisation and classification.

/// Real system folders, supplied by the collector from Windows APIs (not environment variables,
/// which a parent process can spoof). All lower case, without a trailing backslash.
#[derive(Clone, Debug)]
pub struct SystemPaths {
    pub windows: String,
    pub program_files: Vec<String>,
    pub program_data: String,
    pub public: String,
    pub users: String,
}

impl Default for SystemPaths {
    fn default() -> Self {
        Self {
            windows: r"c:\windows".into(),
            program_files: vec![r"c:\program files".into(), r"c:\program files (x86)".into()],
            program_data: r"c:\programdata".into(),
            public: r"c:\users\public".into(),
            users: r"c:\users".into(),
        }
    }
}

/// The kind of folder that a file is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Windows,
    ProgramFiles,
    /// MSIX packages. Files are covered by a package signature, not by one inside each file.
    WindowsApps,
    Temp,
    Downloads,
    Public,
    AppData,
    ProgramData,
    UserProfile,
    Network,
    Other,
}

impl Location {
    /// The folder in words.
    pub fn label(self) -> &'static str {
        match self {
            Self::Windows => "Windows folder",
            Self::ProgramFiles => "Program Files",
            Self::WindowsApps => "Store app folder",
            Self::Temp => "temporary folder",
            Self::Downloads => "Downloads",
            Self::Public => "Public profile",
            Self::AppData => "AppData",
            Self::ProgramData => "ProgramData",
            Self::UserProfile => "user profile",
            Self::Network => "network share",
            Self::Other => "other folder",
        }
    }

    /// Whether a normal user can usually write there. Only a guess from the path, for files whose
    /// real permissions could not be read.
    pub fn user_writable(self) -> bool {
        matches!(self, Self::Temp | Self::Downloads | Self::Public | Self::AppData | Self::UserProfile)
    }
}

/// Folders under Windows that standard users can write to, so "it is in C:\Windows" proves nothing.
const WRITABLE_WINDOWS_SUBDIRS: &[&str] = &[
    r"\temp\",
    r"\tasks\",
    r"\tracing\",
    r"\debug\wia\",
    r"\registration\crmlog\",
    r"\system32\tasks\",
    r"\system32\spool\drivers\color\",
    r"\system32\spool\printers\",
    r"\system32\microsoft\crypto\rsa\machinekeys\",
    r"\syswow64\tasks\",
];

/// Lower-cases, converts slashes, removes NT prefixes and resolves `.` and `..`.
/// Trailing spaces in a folder name are kept on purpose: `C:\Windows \System32` is a known trick.
pub fn normalize(path: &str) -> String {
    let mut p = path.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    for prefix in [r"\\?\unc\", r"\??\unc\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = format!(r"\\{rest}");
        }
    }
    for prefix in [r"\\?\", r"\??\", r"\\.\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = rest.to_owned();
        }
    }
    let (root, rest) = match p.strip_prefix(r"\\") {
        Some(rest) => (r"\\", rest.to_owned()),
        None => ("", p),
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    format!("{root}{}", parts.join("\\"))
}

fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('\\'))
}

/// `path` must already be normalized.
pub fn classify(path: &str, sys: &SystemPaths) -> Location {
    if path.starts_with(r"\\") {
        return Location::Network;
    }
    if let Some(rest) = path.strip_prefix(sys.windows.as_str())
        && rest.starts_with('\\')
    {
        return if WRITABLE_WINDOWS_SUBDIRS.iter().any(|d| rest.starts_with(d)) {
            Location::Temp
        } else {
            Location::Windows
        };
    }
    if let Some(pf) = sys.program_files.iter().find(|d| under(path, d)) {
        return if path[pf.len()..].starts_with(r"\windowsapps\") {
            Location::WindowsApps
        } else {
            Location::ProgramFiles
        };
    }
    if under(path, &sys.public) {
        return Location::Public;
    }
    if under(path, &sys.program_data) {
        return Location::ProgramData;
    }
    if path.contains(r"\appdata\local\temp\") || path.contains(r":\temp\") || path.contains(r":\$recycle.bin\") {
        return Location::Temp;
    }
    if under(path, &sys.users) {
        if path.contains(r"\downloads\") {
            return Location::Downloads;
        }
        return if path.contains(r"\appdata\") { Location::AppData } else { Location::UserProfile };
    }
    Location::Other
}

/// Last path component.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Lower-case file name without `.exe`/`.com`.
pub fn stem(name: &str) -> String {
    let n = file_name(name.trim_matches('"')).to_lowercase();
    n.strip_suffix(".exe").or_else(|| n.strip_suffix(".com")).map(str::to_owned).unwrap_or(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(p: &str) -> Location {
        classify(&normalize(p), &SystemPaths::default())
    }

    #[test]
    fn classifies() {
        assert_eq!(loc(r"C:\Windows\System32\svchost.exe"), Location::Windows);
        assert_eq!(loc(r"\\?\C:\Windows\explorer.exe"), Location::Windows);
        assert_eq!(loc(r"C:\Windows\Temp\a.exe"), Location::Temp);
        assert_eq!(loc(r"C:\Program Files\WindowsApps\x\a.exe"), Location::WindowsApps);
        assert_eq!(loc(r"C:\Users\Public\a.exe"), Location::Public);
        assert_eq!(loc(r"C:\Users\me\AppData\Local\Temp\a.exe"), Location::Temp);
        assert_eq!(loc(r"C:\Users\me\AppData\Roaming\a.exe"), Location::AppData);
        assert_eq!(loc(r"C:\Users\me\Downloads\a.exe"), Location::Downloads);
        assert_eq!(loc(r"\\server\share\a.exe"), Location::Network);
        assert_eq!(loc(r"\\?\UNC\server\share\a.exe"), Location::Network);
        assert_eq!(loc(r"D:\dev\a.exe"), Location::Other);
    }

    #[test]
    fn resists_path_tricks() {
        // Traversal out of a trusted folder, a look-alike folder, and a trailing-space folder.
        assert_eq!(loc(r"C:\Windows\..\Users\Public\a.exe"), Location::Public);
        assert_eq!(loc(r"C:\Windows2\System32\svchost.exe"), Location::Other);
        assert_eq!(loc(r"C:\Windows \System32\svchost.exe"), Location::Other);
        assert_eq!(loc("C:/Windows/System32/spool/drivers/color/a.exe"), Location::Temp);
    }
}
