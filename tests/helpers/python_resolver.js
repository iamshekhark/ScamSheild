const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function findPythonExecutable() {
  // 1. Explicit environment variable override
  if (process.env.PYTHON_BIN && fs.existsSync(process.env.PYTHON_BIN)) {
    return process.env.PYTHON_BIN;
  }

  // 2. Known Windows user installation paths (bypasses Windows execution alias restrictions)
  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA || (process.env.USERPROFILE ? path.join(process.env.USERPROFILE, "AppData", "Local") : null);
    if (localAppData) {
      const knownPaths = [
        path.join(localAppData, "Python", "pythoncore-3.14-64", "python.exe"),
        path.join(localAppData, "Programs", "Python", "Python312", "python.exe"),
        path.join(localAppData, "Programs", "Python", "Python311", "python.exe"),
        path.join(localAppData, "Programs", "Python", "Python310", "python.exe")
      ];
      for (const p of knownPaths) {
        if (fs.existsSync(p)) {
          try {
            const out = execFileSync(p, ["--version"], {
              encoding: "utf8",
              stdio: ["ignore", "pipe", "ignore"],
              timeout: 3000
            });
            if (out && out.includes("Python")) {
              return p;
            }
          } catch {
            // continue
          }
        }
      }
    }
  }

  // 3. Platform-specific standard command names
  const candidates = process.platform === "win32"
    ? ["py", "python", "python3"]
    : ["python3", "python"];

  for (const cmd of candidates) {
    try {
      const out = execFileSync(cmd, ["--version"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 3000
      });
      if (out && (out.includes("Python") || out.includes("python"))) {
        return cmd;
      }
    } catch {
      // try next
    }
  }

  return null;
}

module.exports = { findPythonExecutable };
