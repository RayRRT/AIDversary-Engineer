"""Tests of the WinRM executor that do not require a lab.

They verify that the marker stays LITERAL in the child process command line
(full-text correlation) and that cleanup runs the cleanup step, not the main
command.
"""
from aidversary.executors.base import render_command
from aidversary.executors.winrm_executor import WinRMExecutor
from aidversary.models import Procedure, RiskLevel


def _proc(command="net user /domain", cleanup=""):
    return Procedure(
        id="p", version="1.0.0", technique_id="T1", tactics=("discovery",),
        name="n", description="d", platform="windows", executor="powershell",
        command='Write-Output "aidversary-run:{marker}"\n' + command,
        cleanup=cleanup, risk=RiskLevel.R1,
    )


def _decode_inner_script(outer: str) -> str:
    """Recover the technique script from the base64 embedded in wrap_outer."""
    import base64
    import re
    m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", outer)
    assert m, "the technique base64 was not found in the outer script"
    return base64.b64decode(m.group(1)).decode("utf-16-le")


def test_wrap_outer_marker_literal_and_exit():
    marker = "DEADBEEF"
    outer = WinRMExecutor.wrap_outer(marker, 'net user /domain')
    # Marker in an environment variable AND as a literal string in the child's
    # -Command (what Sysmon sees in CommandLine / ParentCommandLine).
    assert f"$env:AIDVERSARY_MARKER='{marker}'" in outer
    assert f"aidversary-run:{marker}" in outer
    # Re-launches in a child PowerShell with -Command and propagates the exit code.
    assert "-Command $inner" in outer
    assert "exit $LASTEXITCODE" in outer


def test_wrap_outer_preserves_double_quotes_in_technique():
    # The bug that broke Kerberoasting and 'net group "Domain Admins"': the body
    # goes in base64, so the double quotes in the script are kept intact.
    script = 'net group "Domain Admins" /domain\n$x=[ADSI]"LDAP://DC=evilcorp,DC=net"'
    outer = WinRMExecutor.wrap_outer("M", script)
    assert _decode_inner_script(outer) == script


def test_wrap_outer_here_string_safe_base64():
    # The base64 (alphabet A-Za-z0-9+/=) never contains '@, so the single-quoted
    # here-string cannot be closed early, no matter what happens in the input
    # script.
    outer = WinRMExecutor.wrap_outer("M", "Write-Output 'x'@home\n$y=\"z\"")
    assert outer.count("\n'@\n") == 1


def test_render_command_script_override_renders_cleanup():
    # The bug: cleanup rendered proc.command. With script= the correct text is
    # rendered (e.g. proc.cleanup) with the same substitutions.
    proc = _proc(cleanup="klist purge # {marker}")
    main = render_command(proc, "M123")
    clean = render_command(proc, "M123", script=proc.cleanup)
    assert clean == "klist purge # M123"
    assert clean != main
    assert "net user" in main and "net user" not in clean


def test_cleanup_noop_when_no_cleanup_step():
    # With no cleanup step, cleanup() is a no-op (it does not touch the host).
    class _Cfg:
        user = "u"; password = "p"; transport = "ntlm"; port = 5985; scheme = "http"
        configured = True
    ex = WinRMExecutor(_Cfg())
    res = ex.cleanup(_proc(cleanup=""), "evildev", "M", "u")
    assert res.exit_code == 0 and res.command == "" and not res.failed
