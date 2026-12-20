# Scoring honesto: método vs. comportamiento

## El problema que destapó la validación en vivo

En el lote R1 de la Fase 2 (evildev, 2026-12-20) el run dio **11/17 "alertadas"**.
Era engañoso: **9 de esas 11 alertaban por una sola regla**, *AIDV PowerShell
Encoded Scriptblock Execution*. Esa regla salta porque el ejecutor entrega **cada**
técnica como un scriptblock de PowerShell codificado — es decir, el SIEM detectaba
el **mecanismo de entrega del harness**, no la técnica. Cobertura real por
comportamiento: **2/17** (enumeración de cuentas y de grupos de dominio).

Un sistema que reporta 11/17 ahí no es fiable. Y un sistema agéntico que automatiza
esa medición solo produce números falsos más rápido.

## La distinción

Una **regla de método** detecta *cómo* se entregó la acción (PowerShell codificado,
WMI, un runner concreto). Una **regla de comportamiento** detecta *la técnica*
(enumeración de cuentas de dominio, Kerberoasting, volcado de LSASS…).

Regla: **si en un run solo salta una regla de método, la técnica NO está cubierta.**
Cualquier técnica entregada por ese mecanismo saltaría igual, así que no dice nada
sobre la detección de la técnica concreta.

## Cómo se implementa (determinista)

- `catalog/method_rules.yaml` lista los nombres de reglas de método.
  `aidversary/method_rules.py` lo carga; el bucle lo pasa al scorer.
- `scoring.py` separa `behavior_alerts` de las de método:
  - hay alerta de **comportamiento** → `alertado` (TTD de la de comportamiento);
  - solo de **método** → `registrado`, con explicación *"solo alertó una regla de
    método (X); la técnica en sí no está cubierta"*;
  - resto igual que antes.
- Conjunto vacío ⇒ comportamiento idéntico al previo (compatibilidad total; los
  tests existentes no cambian).

## Efecto en la foto de cobertura R1

Con la lista de método poblada, las 9 técnicas que "alertaban" solo por el wrapper
pasan a `registrado` (gaps reales). La cobertura honesta de la Fase 2 R1 queda en
**2/17 por comportamiento** — que es la verdad y el punto de partida correcto para
el bucle cerrado (`docs/closed-loop.md`).

## La otra mitad del arreglo (pendiente, mayor)

Etiquetar la regla de método hace honesta la *medición*. La mejora de *realismo*
es **diversificar la entrega del ejecutor** (no siempre `-EncodedCommand`), para
que el SIEM tenga que detectar la técnica y no el envoltorio. Es un cambio más
profundo en `executors/` y queda como siguiente paso.
