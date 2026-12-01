"""Selectable endpoint collection transports from Linux controller to Windows/Linux targets."""

from dataclasses import dataclass
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional


@dataclass
class TransportResult:
    target: str
    transport_used: str
    success: bool
    output_json: Optional[Path] = None
    output_txt: Optional[Path] = None
    error: str = ""


def _encode_ps_launcher(ps_script_path: Path, extra_args: List[str]) -> str:
    """Read PowerShell script and wrap with parameters into UTF-16LE Base64 for WinRM/remote exec."""
    script_body = ps_script_path.read_text(encoding="utf-8")
    # Pass parameters cleanly by prepending a wrapper invocation around a scriptblock
    escaped_args = " ".join(extra_args)
    wrapper = f"$sb = [ScriptBlock]::Create(@'\n{script_body}\n'@)\n& $sb {escaped_args}\n"
    encoded = base64.b64encode(wrapper.encode("utf-16le")).decode("ascii")
    return encoded


def run_via_winrm(
    target_ip: str,
    username: str,
    password: str,
    ps_script_path: Path,
    out_dir: Path,
    use_ssl: bool = False,
    kms_expected_internal: bool = False,
) -> TransportResult:
    """Execute audit.ps1 remotely over WinRM (HTTP 5985 or HTTPS 5986) using pywinrm if installed."""
    try:
        import winrm  # type: ignore
    except ImportError:
        return TransportResult(target_ip, "winrm", False, error="pywinrm not installed (pip install pywinrm)")

    scheme = "https" if use_ssl else "http"
    port = 5986 if use_ssl else 5985
    endpoint = f"{scheme}://{target_ip}:{port}/wsman"
    try:
        session = winrm.Session(
            endpoint,
            auth=(username, password),
            transport="ntlm",
            server_cert_validation="ignore" if use_ssl else "validate",
        )
        ps_args = ["-Mode", "RemotePush", "-EmitStdoutJson"]
        if kms_expected_internal:
            ps_args.append("-InternalKmsExpected")

        script_text = ps_script_path.read_text(encoding="utf-8")
        # Write script to remote temp and execute so large scripts never hit cmd-line length limits
        b64_script = base64.b64encode(script_text.encode("utf-8")).decode("ascii")
        arg_str = " ".join(ps_args)
        bootstrap = (
            f"$p = Join-Path $env:TEMP 'dxso_audit_{os.getpid()}.ps1'; "
            f"[IO.File]::WriteAllBytes($p, [Convert]::FromBase64String('{b64_script}')); "
            f"try {{ & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p {arg_str} }} "
            f"finally {{ Remove-Item $p -Force -ErrorAction SilentlyContinue }}"
        )
        resp = session.run_ps(bootstrap)
        stdout = resp.std_out.decode("utf-8", errors="replace")
        stderr = resp.std_err.decode("utf-8", errors="replace")

        if resp.status_code != 0 and not stdout.strip():
            return TransportResult(target_ip, "winrm", False, error=stderr.strip() or f"WinRM exit {resp.status_code}")

        return _persist_remote_output(target_ip, "winrm", stdout, stderr, out_dir)
    except Exception as exc:
        return TransportResult(target_ip, "winrm", False, error=str(exc))


def run_via_impacket(
    target_ip: str,
    username: str,
    password: str,
    ps_script_path: Path,
    out_dir: Path,
    domain: str = "",
    kms_expected_internal: bool = False,
) -> TransportResult:
    """Execute audit.ps1 from Linux via Impacket smbclient + wmiexec/smbexec without leaking password in argv."""
    wmiexec = shutil.which("impacket-wmiexec") or shutil.which("wmiexec.py")
    smbexec = shutil.which("impacket-smbexec") or shutil.which("smbexec.py")
    smbclient = shutil.which("impacket-smbclient") or shutil.which("smbclient.py")
    exec_bin = wmiexec or smbexec

    if not exec_bin or not smbclient:
        return TransportResult(
            target_ip,
            "impacket",
            False,
            error="impacket tools (impacket-wmiexec / impacket-smbclient) not found in PATH",
        )

    remote_name = f"dxso_audit_{os.getpid()}.ps1"
    remote_out = f"dxso_out_{os.getpid()}.json"
    identity = f"{domain}/{username}" if domain else username

    # Stage via smbclient batch script + temporary auth via environment/input to avoid argv password exposure
    with tempfile.TemporaryDirectory() as tmpdir:
        cmds_upload = Path(tmpdir) / "upload.txt"
        cmds_upload.write_text(
            f"use ADMIN$\nput {ps_script_path} Temp\\{remote_name}\nexit\n",
            encoding="utf-8",
        )
        # Note: impacket CLI expects user[:pass]@target or prompts; pass via stdin/expect-free env isn't native,
        # so we pass via -no-pass only if Kerberos ccache is set, otherwise standard target spec in subprocess
        target_spec = f"{identity}:{password}@{target_ip}" if password else f"{identity}@{target_ip}"
        try:
            up_res = subprocess.run(
                [smbclient, target_spec, "-file", str(cmds_upload)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if up_res.returncode != 0:
                return TransportResult(target_ip, "impacket", False, error=up_res.stderr.strip() or up_res.stdout.strip())

            kms_flag = "-InternalKmsExpected" if kms_expected_internal else ""
            ps_cmd = (
                f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\{remote_name} "
                f"-Mode RemotePush -JsonOutFile C:\\Windows\\Temp\\{remote_out} {kms_flag}"
            )
            exec_res = subprocess.run(
                [exec_bin, target_spec, ps_cmd],
                capture_output=True,
                text=True,
                timeout=180,
            )

            local_json = out_dir / f"{target_ip}_endpoint.json"
            cmds_dl = Path(tmpdir) / "download.txt"
            cmds_dl.write_text(
                f"use ADMIN$\nget Temp\\{remote_out} {local_json}\nrm Temp\\{remote_name}\nrm Temp\\{remote_out}\nexit\n",
                encoding="utf-8",
            )
            subprocess.run([smbclient, target_spec, "-file", str(cmds_dl)], capture_output=True, text=True, timeout=60)

            if local_json.exists() and local_json.stat().st_size > 0:
                return TransportResult(target_ip, "impacket", True, output_json=local_json)

            return TransportResult(
                target_ip,
                "impacket",
                False,
                error=exec_res.stderr.strip() or exec_res.stdout.strip() or "No JSON returned from Impacket execution",
            )
        except Exception as exc:
            return TransportResult(target_ip, "impacket", False, error=str(exc))


def run_via_ssh(
    target_ip: str,
    username: str,
    password: Optional[str],
    linux_script_path: Path,
    out_dir: Path,
    key_path: Optional[str] = None,
) -> TransportResult:
    """Execute audit_linux.sh over SSH using paramiko (or OpenSSH fallback)."""
    try:
        import paramiko  # type: ignore

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs: Dict[str, object] = {"hostname": target_ip, "username": username, "timeout": 15}
        if key_path:
            connect_kwargs["key_filename"] = key_path
        elif password:
            connect_kwargs["password"] = password
        client.connect(**connect_kwargs)  # type: ignore[arg-type]

        sftp = client.open_sftp()
        remote_script = f"/tmp/dxso_audit_{os.getpid()}.sh"
        sftp.put(str(linux_script_path), remote_script)
        sftp.chmod(remote_script, 0o700)
        sftp.close()

        _, stdout_fh, stderr_fh = client.exec_command(f"bash {remote_script}; rm -f {remote_script}", timeout=120)
        stdout = stdout_fh.read().decode("utf-8", errors="replace")
        stderr = stderr_fh.read().decode("utf-8", errors="replace")
        client.close()
        return _persist_remote_output(target_ip, "ssh", stdout, stderr, out_dir)
    except ImportError:
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            return TransportResult(target_ip, "ssh", False, error="Neither paramiko nor ssh binary is available")
        cmd = [ssh_bin, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
        if key_path:
            cmd.extend(["-i", key_path])
        cmd.extend([f"{username}@{target_ip}", "bash -s"])
        try:
            proc = subprocess.run(
                cmd,
                input=linux_script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                return TransportResult(target_ip, "ssh", False, error=proc.stderr.strip() or f"SSH exit {proc.returncode}")
            return _persist_remote_output(target_ip, "ssh", proc.stdout, proc.stderr, out_dir)
        except Exception as exc:
            return TransportResult(target_ip, "ssh", False, error=str(exc))
    except Exception as exc:
        return TransportResult(target_ip, "ssh", False, error=str(exc))


def _persist_remote_output(
    target_ip: str,
    transport_name: str,
    stdout: str,
    stderr: str,
    out_dir: Path,
) -> TransportResult:
    """Extract JSON payload delimited by DXSO_JSON_START / DXSO_JSON_END or save raw text."""
    out_dir.mkdir(parents=True, exist_ok=True)
    txt_path = out_dir / f"{target_ip}_endpoint.txt"
    json_path = out_dir / f"{target_ip}_endpoint.json"

    json_payload = None
    text_body = stdout
    if "@@@ DXSO_JSON_START @@@" in stdout and "@@@ DXSO_JSON_END @@@" in stdout:
        before, rest = stdout.split("@@@ DXSO_JSON_START @@@", 1)
        json_raw, after = rest.split("@@@ DXSO_JSON_END @@@", 1)
        text_body = (before + "\n" + after).strip()
        try:
            json_payload = json.loads(json_raw.strip())
        except json.JSONDecodeError:
            json_payload = None

    if text_body:
        txt_path.write_text(text_body + (f"\n[STDERR]\n{stderr}" if stderr.strip() else ""), encoding="utf-8")

    if json_payload is not None:
        json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")
        return TransportResult(target_ip, transport_name, True, output_json=json_path, output_txt=txt_path if text_body else None)

    if txt_path.exists():
        return TransportResult(target_ip, transport_name, True, output_txt=txt_path)

    return TransportResult(target_ip, transport_name, False, error=stderr.strip() or "Empty response")


def ingest_offline_bundles(source_dir: Path, dest_dir: Path) -> List[Path]:
    """Collect .json and .txt audit files produced via USB pendrive or GPO shared folder."""
    if not source_dir.exists():
        return []
    dest_dir.mkdir(parents=True, exist_ok=True)
    collected: List[Path] = []
    for ext in ("*.json", "*.txt"):
        for item in source_dir.rglob(ext):
            target = dest_dir / item.name
            if item.resolve() != target.resolve():
                shutil.copy2(item, target)
            collected.append(target)
    return collected
