# Dashboard v2 — la evolución, no solo la foto

El **dashboard v1** (`report html`, `aidversary/dashboard.py`) responde *"¿cómo
estoy ahora en este ejercicio?"*: una foto fija de la cobertura de un ejercicio.

El **dashboard v2** (`report dashboard`, `aidversary/dashboard_v2.py`) responde
*"¿cómo he llegado hasta aquí, en todo?"*. Agrega **todos** los ejercicios del
almacén y muestra la **película**:

- **KPIs globales**: celdas medidas, cubiertas por comportamiento, gaps reales,
  cobertura vigente, TTD mediana y nº de cierres del bucle.
- **Cierres del bucle**: las transiciones inequívocas `gap → cubierto`, con su
  antes/después y TTD. Es la prueba del lazo `emular → medir → desplegar →
  re-medir` funcionando.
- **Para revisar**: los cambios a peor (`cubierto → no cubierto`), marcados para
  un humano — nunca afirmados como regresión (ver abajo).
- **Burndown por ejercicio**: cuántas técnicas estaban cubiertas / en gap en cada
  instante de medición (SVG, sin JS).

```
python -m aidversary.cli report dashboard -o reports/dashboard_v2.html
# o limitar:  --exercise lab-fase2-r1 --exercise lab-fase2-smoke-t1057
```

## De dónde salen los datos

Todo se deriva del almacén, **nada se escribe a mano**. Cada run puntuado es una
medición fechada (`runs.ended_at`) con su resultado y TTD. `Store.measurements()`
devuelve esa historia completa; `history.History` la convierte en un modelo puro
(sin sqlite, sin HTML) del que salen `snapshots()`, `transitions()`, `closures()`
y `current_cells()`. El renderer solo dibuja.

Mismo contrato que v1: un único HTML autocontenido, CSS en línea, sin servidor,
sin red, sin JS, sin dependencias. Determinista salvo la marca de generación.

## La parte honesta: no mentir sobre las transiciones

La historia real reveló tres clases de cambio, y mezclarlas sería mentir:

| Antes → Después            | Clase              | Significado |
|----------------------------|--------------------|-------------|
| `registrado → alertado`    | **CIERRE**         | Gap cerrado (regla desplegada, o espera suficiente). El win. |
| `alertado → registrado`    | **REVISAR**        | Cobertura perdida. ¿Regresión real o **corrección de medición**? El sistema no lo sabe. |
| `error → registrado/…`     | **REPARADO**       | Antes fallaba la ejecución; ahora es medible. |
| `alertado/… → error`       | **REVISAR**        | Se rompió la medición. |

El caso crítico es `alertado → registrado`. En el baseline real, seis técnicas
(T1007, T1012, T1033, T1049, T1082, T1135) lo muestran — **no son regresiones**:
la primera medición usó `--wait-min 25` y contó falsos positivos del wrapper como
"alertado"; la re-línea-base honesta (`--wait-min 75`) los corrigió a
`registrado`. Un burndown ingenuo mostraría "la cobertura empeora" y mentiría.

Por eso el sistema **clasifica, no afirma**: un cambio a peor va a "Para revisar"
con una nota explícita de que puede ser corrección de medición, y lo decide un
humano. Es la misma disciplina del resto del proyecto: *el código juzga lo que
puede verificar; lo ambiguo se expone, no se inventa.*

### Nota sobre el burndown

El burndown es **operativo**: no aplica caducidad (TTL). Toda medición estaba
vigente cuando se hizo; la caducidad es un asunto del estado **actual** (eso lo
cubre v1 y los KPIs de "cobertura vigente"), no de la historia.

## Lo que todavía no es

Con pocos snapshots por ejercicio, el burndown es un "antes/después", no una
curva larga. Crece solo: cada campaña o re-línea-base añade un punto real. No
hay datos sintéticos ni rellenos.
