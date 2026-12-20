# Bucle cerrado de detección (emular → medir → proponer → desplegar → re-medir)

El valor de talla mundial de AIDversary no es "más agentes": es un **bucle
cerrado en el que puedes confiar**, con el scorer determinista como único juez.
Este documento describe el bucle y las piezas que lo hacen posible.

## El bucle

1. **Emular** una técnica (WinRM, marcador en la línea de comandos).
2. **Medir** en el SIEM: ¿llegó la telemetría? ¿saltó una alerta? → resultado de
   la rúbrica (`scoring.py`), con tiempo-hasta-detección.
3. **Proponer** detección para los gaps (`agents/detection.py`), prefiriendo una
   **regla pública** importada de Sigma/ESCU (`detections/`) sobre una derivada
   de nuestra propia telemetría (que es circular).
4. **Desplegar** la regla propuesta como saved search de Splunk —
   `detections deploy`— tras aprobación humana. Nunca la despliega un agente.
5. **Re-emular** y **re-medir**: demostrar con un **delta de cobertura** que el
   gap se cerró. El scorer determinista es el testigo; no es una afirmación.

## La honestidad de la medición (requisito previo)

Un sistema agéntico que automatiza mediciones poco fiables solo produce ruido más
rápido. Por eso:

- **Correlación por marcador único** (UUID en la línea de comandos): sin falsos
  positivos. La regla desplegada se correlaciona por el MISMO marcador que el run
  (ver `detections/deploy.py`), no por una heurística aparte.
- **Reglas de método vs. de comportamiento.** Una regla que detecta el *mecanismo
  de entrega* (p. ej. "PowerShell codificado") no es detección de la *técnica*: si
  solo salta esa, la técnica sigue sin cubrir. El scorer lo distingue para que la
  cobertura no mienta (ver `docs/scoring-honesto.md`).

## Despliegue de reglas (`detections deploy`)

`detections/deploy.py` convierte la SPL de coincidencia (del conversor Sigma→SPL o
del agente) en una saved search programada idéntica en formato a las reglas AIDV
del lab: extrae `aidv_marker` y `src_ip` con `rex`, fija `rule_name`/`severity`/
`technique` con `eval`, y escribe en el índice resumen `aidversary_alerts` que
`SplunkConnector.fetch_alerts` lee.

```bash
# Ver la saved search sin desplegar (no necesita admin)
python -m aidversary.cli detections deploy --technique T1016 --dry-run

# Desplegar de verdad (requiere credenciales de admin de Splunk)
python -m aidversary.cli detections deploy --technique T1016
```

### Credenciales de admin

El token normal (`svc_aidversary`, rol `aidversary_ro`) es de **solo lectura a
propósito**. Desplegar exige escritura, así que va por una credencial aparte que
el operador provee por entorno y que nunca se escribe en el repo:

```
AIDVERSARY_SPLUNK_ADMIN_TOKEN=...        # o bien
AIDVERSARY_SPLUNK_ADMIN_USER=...
AIDVERSARY_SPLUNK_ADMIN_PASSWORD=...
```

`deploy_rule` es idempotente: si la saved search ya existe, la actualiza.

## Prueba de concepto: T1016

Línea base (lote R1 en vivo, 2026-12-20): **T1016 = `registrado`** — la telemetría
(`ipconfig`/`nltest`) llega a Splunk pero ninguna regla la convierte en alerta. Es
un gap limpio (no existe regla AIDV para T1016, a diferencia de T1018).

Bucle: `detections deploy --technique T1016` despliega la regla pública (perfil
`rawtext`) → se re-emula T1016 → debe pasar a `alertado` por una regla de
comportamiento específica, con el delta de cobertura +1 **real** (no por el
wrapper). Esa es la demostración de que el bucle funciona.

Resultado (2026-12-20): **T1016 `registrado`→`alertado`** (regla "Network
Configuration Discovery", TTD 89s) y **T1057 `registrado`→`alertado`** (regla
"Process Discovery via tasklist", TTD 116s). Dos gaps cerrados, certificados por
el scorer.

## Lección de autoría de reglas (correlación por marcador)

La correlación ata la alerta al run por el **marcador** (UUID). El marcador viaja
en la línea de comandos del PowerShell del ejecutor, así que aparece en el evento
de ese proceso y en el `ParentCommandLine` de sus **hijos directos** (p. ej.
`cmd.exe`), pero **no** en los nietos. Por tanto una regla de comportamiento debe
casar el evento que lleva el marcador:

- ✅ casar el **término del comando** del hijo directo (`"ipconfig /all"`,
  `"tasklist"`): ese evento tiene el marcador en su `ParentCommandLine`.
- ❌ casar el `Image` del nieto (`"tasklist.exe"`): ese evento no lleva el
  marcador → la alerta no correlaciona y el gap no se cierra.

El primer intento de la regla de T1057 cazaba `tasklist.exe` (nieto) y quedó
`registrado` ("solo alertó una regla de método"); corregida a `tasklist` (cmdline
del hijo) cerró el gap. El propio bucle destapó el fallo — esa es la señal de un
sistema fiable.
