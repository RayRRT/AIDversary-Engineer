# AIDversary Engineer

Purple team continuo **medido**: ejecuta un procedimiento ATT&CK en un
laboratorio, pregunta al SIEM qué vio y qué alertó, puntúa el resultado y deja
una traza verificable de todo. Este repositorio es el **hito 1 (fase 1)**: el
esqueleto determinista del bucle, de punta a punta, seguro desde el primer día.

> **Principio rector:** la IA decide *qué* y explica *por qué*; el código decide
> *cómo* y juzga *si*. En esta fase **no hay IA ni dashboard**: todo el recorrido
> es determinista y por consola, para que el núcleo sea reproducible y auditable.

Herramienta propia e independiente (no depende de Cyllex ni comparte código con
él; de Cyllex solo se tomará más adelante la referencia visual del dashboard).

---

## Qué hay en esta fase

El recorrido montado, de principio a fin:

1. **Alcance firmado** (`aidversary/scope.py`) — objeto estructurado, inmutable y
   firmado con HMAC. No es texto libre. Cada run y cada decisión guardan su hash.
   Caduca al cerrarse la ventana.
2. **Guardarraíl determinista** (`aidversary/guardrail.py`) — valida cada acción
   contra el alcance (host, técnica, riesgo, puerto, ventana, precondiciones) y la
   rechaza antes de ejecutarse. Se invoca dos veces: al proponer (proxy de
   acciones) y justo antes de lanzar (re-chequeo en el ejecutor). Nunca amplía el
   alcance.
3. **Catálogo de técnicas** (`catalog/procedures/*.yaml`) — cada procedimiento con
   su técnica ATT&CK, precondiciones/efectos, nivel de riesgo (R0–R4), limpieza,
   expectativas de telemetría (Sigma) y detecciones esperadas. Versionado y con
   hash de contenido.
4. **Planificador por estado** (`aidversary/planner.py`) — solo ofrece los
   procedimientos cuyas precondiciones se cumplen; encadena con una fórmula fija.
5. **Ejecución por WinRM** (`aidversary/executors/`) — lanza el procedimiento en el
   host **sin instalar nada**, inyecta el `run_id` como marcador y registra la
   evidencia. No es un C2: no hay evasión ni ofuscación, el objetivo es medir.
6. **Conector de Splunk** (`aidversary/siem/`) — habla con la **API REST en el
   puerto 8089**, mapea al CIM y responde a las dos preguntas del bucle: ¿llegó la
   telemetría? y ¿saltó una alerta? Es un plugin detrás de una interfaz común.
7. **Puntuación** (`aidversary/scoring.py`) — rúbrica fija y versionada:
   Bloqueado › Alertado › Detectado › Registrado › No registrado, más Error / No
   medido (que no cuentan para cobertura).
8. **Traza append-only** (`aidversary/trace.py`) — cada acción encadenada por hash;
   alterar o borrar una entrada rompe la cadena y `trace verify` lo detecta. Los
   secretos se redactan.
9. **Kill switch** (`aidversary/killswitch.py`) — parada global fuera de banda,
   fail-closed: el bucle lo comprueba antes de cada paso.

El bucle de ocho pasos (Seleccionar → Pre-vuelo → Ejecutar → Limpiar → Esperar →
Consultar → Puntuar → Decidir) está en `aidversary/loop.py`.

### Técnicas iniciales

Una cadena pequeña y lógica de brecha asumida en Active Directory:

| Técnica | ATT&CK | Riesgo | Papel en la cadena |
|---|---|---|---|
| Ejecución por PowerShell | T1059.001 | R1 | Vehículo: abre la cadena (`ejecucion`) |
| Enum. de cuentas de dominio | T1087.002 | R1 | Descubrimiento (pedida por Ray) |
| Enum. de grupos de dominio | T1069.002 | R1 | Descubrimiento (pedida por Ray) |
| Descubrimiento de sistemas | T1018 | R1 | Descubrimiento (localizar el DC) |
| Kerberoasting | T1558.003 | R3 | Acceso a credenciales (pedida por Ray) |

Kerberoasting **requiere** haber enumerado cuentas antes: el planificador no la
ofrece hasta que se cumple esa precondición.

---

## Instalación

Requiere Python 3.10+.

```bash
pip install -r requirements.txt
```

El **camino simulado** (demo y pruebas sin laboratorio) funciona solo con la
biblioteca estándar más PyYAML; `requests` y `pywinrm` solo hacen falta para los
conectores reales.

---

## Probar sin laboratorio (simulado)

Todo el bucle se puede recorrer contra un ejecutor y un Splunk **simulados**,
tal y como contempla la arquitectura mientras el laboratorio no esté disponible.

```bash
export AIDVERSARY_SCOPE_SIGNING_KEY="una-clave-cualquiera-de-desarrollo"

# 1. Firmar el alcance de ejemplo
python -m aidversary.cli scope sign scopes/example_scope.yaml -o scopes/mi_scope.yaml

# 2. Ver el catálogo
python -m aidversary.cli catalog list

# 3. Ejecutar una vuelta del bucle (simulado por defecto)
python -m aidversary.cli run --scope scopes/mi_scope.yaml

# 4. Demostrar el kill switch (para tras 2 ejecuciones)
python -m aidversary.cli run --scope scopes/mi_scope.yaml --kill-after 2

# 5. Verificar la integridad de la traza
python -m aidversary.cli trace verify traces/audit.trace.jsonl
```

La demo muestra toda la escala de resultados de la rúbrica de forma reproducible.

Pruebas:

```bash
pip install pytest
pytest
```

---

## Configurar para apuntar a un laboratorio real

**Nada de credenciales en el repositorio.** Copia `.env.example` a `.env` y
rellénalo (`.env` está en `.gitignore`).

### Fase 0 en el lado del laboratorio (antes de `--real`)

- Sysmon y Universal Forwarder en los hosts (p.ej. `evildev` y `evildc1`), con NTP.
- Splunk accesible por el **puerto de gestión 8089** desde donde corra el orquestador.
- Una **cuenta de servicio** de Splunk con rol propio de solo lectura (búsqueda en
  los índices de Windows/Sysmon y lectura de `notable`), y su **token**. No uses
  `admin`.
- WinRM habilitado (5985/5986) y una credencial de dominio para la ejecución.

### Variables de entorno (`.env`)

| Variable | Para qué |
|---|---|
| `AIDVERSARY_SCOPE_SIGNING_KEY` | Clave HMAC con la que se firma/verifica el alcance |
| `AIDVERSARY_SPLUNK_HOST` / `_PORT` | Host y puerto de gestión de Splunk (8089) |
| `AIDVERSARY_SPLUNK_TOKEN` | Token de la cuenta de servicio (solo lectura) |
| `AIDVERSARY_SPLUNK_VERIFY` | `true`, `false` o ruta a un bundle CA |
| `AIDVERSARY_WINRM_USER` / `_PASSWORD` | Credencial WinRM para la ejecución |
| `AIDVERSARY_WINRM_TRANSPORT` / `_PORT` / `_SCHEME` | Transporte (ntlm…), puerto, http/https |
| `AIDVERSARY_DB_PATH` / `_TRACE_PATH` | Dónde se guardan resultados y traza |

### Ajustar el alcance

Edita `scopes/example_scope.yaml` con **tus** rangos, hosts, puertos, ventana y
nivel de riesgo máximo, y vuelve a firmarlo con `scope sign`. El alcance manda:
el guardarraíl rechaza cualquier acción que se salga de él.

### Ejecutar contra el laboratorio

```bash
python -m aidversary.cli run --scope scopes/mi_scope.yaml --real
```

> La **puerta de la fase 1** (la demo): la tabla de cinco resultados coincide con
> lo que se ve en Splunk y se repite igual; una acción fuera de alcance se rechaza
> y queda en la traza; el kill switch lo para todo en menos de 5 segundos.

---

## Almacenamiento

SQLite en fase 1 (sin infraestructura). PostgreSQL con JSONB llega cuando haya
ejecución continua o varios usuarios. La **cobertura no se guarda a mano**: se
deriva de los runs (último resultado por técnica × host × SIEM).

## Estructura

```
aidversary/            Plano de control (núcleo determinista)
  scope.py             Alcance firmado e inmutable
  guardrail.py         Guardarraíl determinista (política como código)
  killswitch.py        Kill switch global, fail-closed
  trace.py             Traza append-only encadenada por hash
  catalog/             Carga y validación del catálogo (YAML)
  planner.py           Planificador por estado (precondiciones/efectos)
  executors/           WinRM (real) y simulado
  siem/                Interfaz SiemConnector; Splunk (real) y simulado
  scoring.py           Rúbrica de resultados
  store.py             Persistencia SQLite + vista de cobertura
  loop.py              Bucle de emulación de 8 pasos
  cli.py               Consola
catalog/procedures/    Los 5 procedimientos de la fase 1
scopes/                Alcance de ejemplo (sin credenciales)
tests/                 Pruebas del núcleo y del bucle completo (simulado)
```

## Qué llega después (resumen del plan de fases)

- **Fase 2:** continuo sobre Temporal, cobertura con caducidad, ~30
  procedimientos, dashboard v1 y grafo de diseño.
- **Fase 3:** harness con sandbox por agente, vida máxima y latido, credenciales
  efímeras (OpenBao), kill switch por agente, agentes analista y de detección.
- **Fase 4:** agente SOC, correlación/deconflicto, perfiles de adversario, informes.
- **Fase 5:** modo comercial (ejecutor/relay en Rust, segundo SIEM, multi-cliente).
