# Detecciones públicas importables (Sigma / ESCU)

Este directorio es donde se dejan **reglas de detección en formato Sigma** para
reutilizarlas. AIDversary las convierte, de forma determinista y sin IA, a SPL
apta para el despliegue real con `python -m aidversary detections import`.

## Qué poner aquí

- Reglas de **Sigma** (`SigmaHQ/sigma`, `rules/windows/...`), bajo la licencia
  de Sigma (Detection Rule License). Descárgalas tú; no se versionan en este repo
  para no mezclar licencias.
- Detecciones de **Splunk ESCU** reexpresadas como Sigma, o cualquier regla
  propia en el mismo formato.

Solo los `*.yml` / `*.yaml` de este directorio se leen.

## El detalle que importa: el perfil de campos

Las reglas Sigma públicas están escritas contra **campos normalizados**
(`Image`, `CommandLine`, ...). En este lab Sysmon entra como `XmlWinEventLog`
**genérico, sin la TA**, así que esos campos **no existen** y una conversión
estándar no casaría nada. Por eso el conversor aplica un *perfil*:

- `--profile rawtext` (por defecto): degrada cada selector de campo a un
  **término de texto pleno** sobre el índice `wineventlog`. Es lo que casa en
  este lab hoy. `EventID` sí se traduce a `EventCode=N`.
- `--profile cim`: emite SPL basada en campos (para el día que instales la TA de
  Sysmon / CIM). Es el *seam* hacia pySigma.

## Uso

```bash
# Ver la SPL que produciría cada regla para el lab
python -m aidversary detections import --dir catalog/detections --profile rawtext

# Qué técnicas del catálogo ya tienen regla pública y cuáles son gaps
python -m aidversary detections coverage --dir catalog/detections
```

## Subconjunto de Sigma soportado

`condition`: `and` / `or` / `not`, paréntesis, y los cuantificadores
`1 of sel*` / `all of sel*` / `all of them`. Modificadores de campo:
`contains`, `startswith`, `endswith`, `all` e igualdad simple. Lo que quede
fuera **no se convierte en silencio**: se reporta con su motivo en la salida.

Los dos ficheros `example_*.yml` son ejemplos **sintéticos de autoría propia**
(no copiados de fuentes públicas), solo para que el comando tenga algo que
convertir sin que tengas que descargar nada.
