use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub(super) const PROBED_BINARIES: &[&str] = &[
    "python3",
    "sage",
    "gcc",
    "g++",
    "ld",
    "gdb",
    "gdb-multiarch",
    "readelf",
    "objdump",
    "nm",
    "strings",
    "file",
    "checksec",
    "r2",
    "rizin",
    "ghidra",
    "tshark",
    "binwalk",
    "unsquashfs",
    "exiftool",
    "steghide",
    "zsteg",
    "sqlite3",
    "curl",
    "mitmproxy",
    "ffuf",
    "forge",
    "cast",
    "anvil",
    "solc",
    "vyper",
    "solana",
    "anchor",
    "sui",
    "aptos",
    "scarb",
    "iverilog",
    "vvp",
    "yosys",
    "sox",
    "ffmpeg",
    "docker",
    "openssl",
    "flatter",
    "fplll",
    "ecm",
    "gp",
    "rg",
    "yq",
    "ruff",
    "bandit",
    "ast-grep",
    "pngcheck",
    "zbarimg",
    "oleid",
    "olevba",
    "yara",
    "pdfid",
    "mutool",
    "ffprobe",
    "identify",
    "zipinfo",
    "fsstat",
    "tsk_recover",
    "nasm",
    "strace",
    "ltrace",
    "patchelf",
    "pwninit",
    "ROPgadget",
    "ropper",
    "one_gadget",
    "seccomp-tools",
    "qemu-system-x86_64",
    "qemu-aarch64",
    "qemu-arm",
    "qemu-mips",
    "unzip",
    "7z",
    "unrar",
    "zstd",
    "tesseract",
    "vol",
    "fls",
    "icat",
    "mmls",
    "foremost",
    "pdfinfo",
    "pdftotext",
    "qpdf",
    "pdfimages",
    "capinfos",
    "editcap",
    "tcpdump",
    "wasm2wat",
    "jadx",
    "apktool",
    "upx",
    "node",
    "whois",
    "dig",
    "jq",
    "wasm-objdump",
    "javac",
    "javap",
    "go",
    "rustc",
    "clang",
    "protoc",
    "nc",
    "socat",
    "cloudflared",
    "ngrok",
    "bore",
    "ruby",
    "perl",
    "php",
    "git",
    "john",
    "hashcat",
];

pub(super) const BINARY_ALIASES: &[(&str, &str)] = &[
    ("vol3", "vol"),
    ("volatility3", "vol"),
    ("analyzeHeadless", "ghidra"),
    ("mitmdump", "mitmproxy"),
    ("radare2", "r2"),
];

pub(super) const PROBED_PYTHON_MODULES: &[(&str, &str)] = &[
    ("z3", "z3"),
    ("sympy", "sympy"),
    ("gmpy2", "gmpy2"),
    ("flint", "flint"),
    ("Crypto", "pycryptodome"),
    ("cryptography", "cryptography"),
    ("ecdsa", "ecdsa"),
    ("fpylll", "fpylll"),
    ("cypari2", "cypari2"),
    ("numpy", "numpy"),
    ("scipy", "scipy"),
    ("matplotlib", "matplotlib"),
    ("pwn", "pwntools"),
    ("capstone", "capstone"),
    ("unicorn", "unicorn"),
    ("angr", "angr"),
    ("requests", "requests"),
    ("httpx", "httpx"),
    ("bs4", "beautifulsoup4"),
    ("jwt", "pyjwt"),
    ("playwright", "playwright"),
    ("websockets", "websockets"),
    ("aiohttp", "aiohttp"),
    ("scapy", "scapy"),
    ("pyshark", "pyshark"),
    ("PIL", "pillow"),
    ("cv2", "opencv"),
    ("elftools", "pyelftools"),
    ("pefile", "pefile"),
    ("pytesseract", "pytesseract"),
    ("pypdf", "pypdf"),
    ("fitz", "pymupdf"),
    ("Evtx", "python-evtx"),
    ("docx", "python-docx"),
    ("openpyxl", "openpyxl"),
    ("exifread", "exifread"),
    ("mutagen", "mutagen"),
    ("soundfile", "soundfile"),
    ("qrcode", "qrcode"),
    ("web3", "web3"),
    ("eth_abi", "eth_abi"),
    ("eth_account", "eth_account"),
    ("solders", "solders"),
    ("torch", "torch"),
    ("onnxruntime", "onnxruntime"),
    ("safetensors", "safetensors"),
    ("sklearn", "scikit-learn"),
    ("dns", "dnspython"),
    ("networkx", "networkx"),
    ("google.protobuf", "protobuf"),
    ("numba", "numba"),
    ("cython", "cython"),
    ("cantools", "cantools"),
    ("can", "python-can"),
    ("cvxpy", "cvxpy"),
    ("optuna", "optuna"),
    ("pysat", "pysat"),
    ("pycryptosat", "pycryptosat"),
    ("ortools", "ortools"),
    ("Registry", "python-registry"),
    ("olefile", "olefile"),
    ("zstandard", "zstandard"),
    ("magic", "python-magic"),
    ("png", "pypng"),
];

pub(super) const PYTHON_MODULE_ALIASES: &[(&str, &str)] = &[("Cryptodome", "pycryptodome")];

const SAGE_COLOCATED_BINARIES: &[&str] = &["flatter", "fplll", "ecm", "gp"];
const SAGE_PYTHON_MODULES: &[(&str, &str)] = &[
    ("fpylll", "fpylll"),
    ("cypari2", "cypari2"),
    ("flint", "flint"),
    ("ortools", "ortools"),
    ("pysat", "pysat"),
    ("pycryptosat", "pycryptosat"),
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainInventory {
    pub binaries: BTreeSet<String>,
    pub python_modules: BTreeSet<String>,
    pub resolved_binaries: BTreeMap<String, PathBuf>,
    pub sage_python: Option<PathBuf>,
}

impl ToolchainInventory {
    pub fn detect_cached() -> &'static Self {
        static CACHE: OnceLock<ToolchainInventory> = OnceLock::new();
        CACHE.get_or_init(Self::detect_now)
    }

    pub fn from_sets(binaries: &[&str], python_modules: &[&str]) -> Self {
        Self {
            binaries: binaries.iter().map(|s| (*s).to_owned()).collect(),
            python_modules: python_modules.iter().map(|s| (*s).to_owned()).collect(),
            resolved_binaries: BTreeMap::new(),
            sage_python: None,
        }
    }

    pub fn detect_now() -> Self {
        let (mut binaries, mut resolved_binaries) = detect_path_binaries_with_paths(PROBED_BINARIES);
        let sys_python_canon = find_binary_on_path("python3")
            .map(|p| fs::canonicalize(&p).unwrap_or(p));
        let mut python_modules = if binaries.contains("python3") {
            let mut combined: Vec<(&str, &str)> =
                Vec::with_capacity(PROBED_PYTHON_MODULES.len() + PYTHON_MODULE_ALIASES.len());
            combined.extend_from_slice(PROBED_PYTHON_MODULES);
            combined.extend_from_slice(PYTHON_MODULE_ALIASES);
            detect_python_modules_with_bin(Path::new("python3"), &combined)
        } else {
            BTreeSet::new()
        };
        let mut sage_python = None;
        if binaries.contains("sage")
            && let Some(sage_path) = resolved_binaries
                .get("sage")
                .cloned()
                .or_else(|| find_binary_on_path("sage"))
        {
            sage_python = probe_sage_companion_tools_with_paths(
                &sage_path,
                sys_python_canon.as_deref(),
                &mut binaries,
                &mut resolved_binaries,
                &mut python_modules,
            );
        }
        Self {
            binaries,
            python_modules,
            resolved_binaries,
            sage_python,
        }
    }

    pub fn has_binary(&self, name: &str) -> bool {
        self.binaries.contains(name)
    }

    pub fn binary_path(&self, name: &str) -> Option<&Path> {
        self.resolved_binaries.get(name).map(PathBuf::as_path)
    }

    pub fn sage_python_path(&self) -> Option<&Path> {
        self.sage_python.as_deref()
    }

    pub fn has_python_module(&self, label: &str) -> bool {
        self.python_modules.contains(label)
    }

    pub fn partition_tools(
        &self,
        binaries: &[&str],
        python_modules: &[&str],
    ) -> (Vec<String>, Vec<String>) {
        let mut available = Vec::new();
        let mut missing = Vec::new();

        for &bin in binaries {
            if self.has_binary(bin) {
                available.push(bin.to_owned());
            } else {
                missing.push(bin.to_owned());
            }
        }
        for &py in python_modules {
            let tag = format!("py:{py}");
            if self.has_python_module(py) {
                available.push(tag);
            } else {
                missing.push(tag);
            }
        }
        (available, missing)
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn search_path_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
                dirs.push(dir);
            }
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let foundry_bin = PathBuf::from(home).join(".foundry").join("bin");
        if seen.insert(foundry_bin.clone()) {
            dirs.push(foundry_bin);
        }
    }
    let ghidra_support = PathBuf::from("/opt/ghidra/support");
    if seen.insert(ghidra_support.clone()) {
        dirs.push(ghidra_support);
    }
    dirs
}

#[cfg(test)]
pub(super) fn detect_path_binaries_in_dirs(
    dirs: &[PathBuf],
    names: &[&str],
    aliases: &[(&str, &str)],
) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for &name in names {
        for dir in dirs {
            if is_executable_file(&dir.join(name)) {
                found.insert(name.to_owned());
                break;
            }
        }
    }
    for &(alias_exe, canonical) in aliases {
        if found.contains(canonical) || !names.contains(&canonical) {
            continue;
        }
        for dir in dirs {
            if is_executable_file(&dir.join(alias_exe)) {
                found.insert(canonical.to_owned());
                break;
            }
        }
    }
    found
}

fn detect_path_binaries_with_paths(
    names: &[&str],
) -> (BTreeSet<String>, BTreeMap<String, PathBuf>) {
    let dirs = search_path_dirs();
    let mut found = BTreeSet::new();
    let mut paths = BTreeMap::new();
    for &name in names {
        for dir in &dirs {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                found.insert(name.to_owned());
                paths.insert(name.to_owned(), cand);
                break;
            }
        }
    }
    for &(alias_exe, canonical) in BINARY_ALIASES {
        if found.contains(canonical) || !names.contains(&canonical) {
            continue;
        }
        for dir in &dirs {
            let cand = dir.join(alias_exe);
            if is_executable_file(&cand) {
                found.insert(canonical.to_owned());
                paths.insert(canonical.to_owned(), cand);
                break;
            }
        }
    }
    (found, paths)
}

fn find_binary_on_path(name: &str) -> Option<PathBuf> {
    for dir in search_path_dirs() {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
pub(super) fn probe_sage_companion_tools_with_sys_python(
    sage_path: &Path,
    sys_python_canon: Option<&Path>,
    binaries: &mut BTreeSet<String>,
    python_modules: &mut BTreeSet<String>,
) {
    let mut resolved = BTreeMap::new();
    let _ = probe_sage_companion_tools_with_paths(
        sage_path,
        sys_python_canon,
        binaries,
        &mut resolved,
        python_modules,
    );
}

fn probe_sage_companion_tools_with_paths(
    sage_path: &Path,
    sys_python_canon: Option<&Path>,
    binaries: &mut BTreeSet<String>,
    resolved_binaries: &mut BTreeMap<String, PathBuf>,
    python_modules: &mut BTreeSet<String>,
) -> Option<PathBuf> {
    let resolved = fs::canonicalize(sage_path).unwrap_or_else(|_| sage_path.to_path_buf());
    let sage_dir = resolved.parent()?;
    let mut candidate_dirs = vec![sage_dir.to_path_buf()];
    let nested_bin = sage_dir.join("bin");
    if nested_bin.is_dir() && nested_bin != sage_dir {
        candidate_dirs.push(nested_bin);
    }
    for dir in &candidate_dirs {
        for &bin_name in SAGE_COLOCATED_BINARIES {
            let cand = dir.join(bin_name);
            if is_executable_file(&cand) {
                binaries.insert(bin_name.to_owned());
                resolved_binaries
                    .entry(bin_name.to_owned())
                    .or_insert(cand);
            }
        }
    }
    for dir in &candidate_dirs {
        for py_name in ["python3", "python"] {
            let py_path = dir.join(py_name);
            if is_executable_file(&py_path) {
                let py_canon = fs::canonicalize(&py_path).unwrap_or_else(|_| py_path.clone());
                if sys_python_canon.is_some_and(|sys_p| sys_p == py_canon.as_path()) {
                    return None;
                }
                let extra = detect_python_modules_with_bin(&py_path, SAGE_PYTHON_MODULES);
                python_modules.extend(extra);
                return Some(py_path);
            }
        }
    }
    None
}

pub(super) fn detect_python_modules_with_bin_in_dir(
    python_bin: &Path,
    specs: &[(&str, &str)],
    current_dir: Option<&Path>,
) -> BTreeSet<String> {
    const PYTHON_PROBE_TIMEOUT_MS: u64 = 2_500;
    let mut found = BTreeSet::new();
    let pairs: Vec<String> = specs
        .iter()
        .map(|(imp, lbl)| format!("('{imp}','{lbl}')"))
        .collect();
    let script = format!(
        "import importlib.util as u, os, sys\ncwd = os.path.realpath(os.getcwd())\nsys.path = [p for p in sys.path if p not in ('', '.') and os.path.realpath(p) != cwd]\nfor m,l in [{}]:\n try:\n  if u.find_spec(m) is not None:\n   print(l)\n except Exception:\n  pass",
        pairs.join(",")
    );
    let mut cmd = Command::new(python_bin);
    cmd.arg("-c")
        .arg(&script)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    let Ok(mut child) = cmd.spawn() else {
        return found;
    };

    let deadline = Instant::now() + Duration::from_millis(PYTHON_PROBE_TIMEOUT_MS);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                if let Ok(output) = child.wait_with_output() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    for line in stdout.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            found.insert(trimmed.to_owned());
                        }
                    }
                }
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    found
}

fn detect_python_modules_with_bin(
    python_bin: &Path,
    specs: &[(&str, &str)],
) -> BTreeSet<String> {
    detect_python_modules_with_bin_in_dir(python_bin, specs, None)
}
