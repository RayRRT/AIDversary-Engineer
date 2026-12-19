"""Pruebas del ejecutor WinRM que no requieren laboratorio.

Verifican que el marcador queda LITERAL en la linea de comandos del proceso hijo
(correlacion por texto pleno) y que la limpieza ejecuta el paso de limpieza, no
el comando principal.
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
    """Recupera el script de la tecnica del base64 incrustado en wrap_outer."""
    import base64
    import re
    m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", outer)
    assert m, "no se encontro el base64 de la tecnica en el script externo"
    return base64.b64decode(m.group(1)).decode("utf-16-le")


def test_wrap_outer_marker_literal_and_exit():
    marker = "DEADBEEF"
    outer = WinRMExecutor.wrap_outer(marker, 'net user /domain')
    # Marcador en variable de entorno Y como cadena literal en el -Command del
    # hijo (lo que Sysmon ve en CommandLine / ParentCommandLine).
    assert f"$env:AIDVERSARY_MARKER='{marker}'" in outer
    assert f"aidversary-run:{marker}" in outer
    # Relanza en un PowerShell hijo con -Command y propaga el codigo de salida.
    assert "-Command $inner" in outer
    assert "exit $LASTEXITCODE" in outer


def test_wrap_outer_preserves_double_quotes_in_technique():
    # El bug que rompia Kerberoasting y 'net group "Domain Admins"': el cuerpo va
    # en base64, asi que las comillas dobles del script se conservan intactas.
    script = 'net group "Domain Admins" /domain\n$x=[ADSI]"LDAP://DC=evilcorp,DC=net"'
    outer = WinRMExecutor.wrap_outer("M", script)
    assert _decode_inner_script(outer) == script


def test_wrap_outer_here_string_safe_base64():
    # El base64 (alfabeto A-Za-z0-9+/=) nunca contiene '@, asi que el here-string
    # de comillas simples no se puede cerrar antes de tiempo, pase lo que pase en
    # el script de entrada.
    outer = WinRMExecutor.wrap_outer("M", "Write-Output 'x'@home\n$y=\"z\"")
    assert outer.count("\n'@\n") == 1


def test_render_command_script_override_renders_cleanup():
    # El bug: cleanup renderizaba proc.command. Con script= se renderiza el
    # texto correcto (p. ej. proc.cleanup) con las mismas sustituciones.
    proc = _proc(cleanup="klist purge # {marker}")
    main = render_command(proc, "M123")
    clean = render_command(proc, "M123", script=proc.cleanup)
    assert clean == "klist purge # M123"
    assert clean != main
    assert "net user" in main and "net user" not in clean


def test_cleanup_noop_when_no_cleanup_step():
    # Sin paso de limpieza, cleanup() es un no-op (no toca el host).
    class _Cfg:
        user = "u"; password = "p"; transport = "ntlm"; port = 5985; scheme = "http"
        configured = True
    ex = WinRMExecutor(_Cfg())
    res = ex.cleanup(_proc(cleanup=""), "evildev", "M", "u")
    assert res.exit_code == 0 and res.command == "" and not res.failed
