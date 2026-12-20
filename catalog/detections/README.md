# Importable public detections (Sigma / ESCU)

This directory is where you drop **detection rules in Sigma format** to reuse
them. AIDversary converts them, deterministically and without AI, into SPL fit
for the real deployment with `python -m aidversary detections import`.

## What to put here

- **Sigma** rules (`SigmaHQ/sigma`, `rules/windows/...`), under the Sigma license
  (Detection Rule License). Download them yourself; they are not versioned in
  this repo so as not to mix licenses.
- **Splunk ESCU** detections re-expressed as Sigma, or any rule of your own in
  the same format.

Only the `*.yml` / `*.yaml` files in this directory are read.

## The detail that matters: the field profile

Public Sigma rules are written against **normalized fields** (`Image`,
`CommandLine`, ...). In this lab Sysmon arrives as a **generic `XmlWinEventLog`,
without the TA**, so those fields **do not exist** and a standard conversion
would match nothing. That is why the converter applies a *profile*:

- `--profile rawtext` (default): degrades each field selector to a **full-text
  term** over the `wineventlog` index. It is what matches in this lab today.
  `EventID` is translated to `EventCode=N`.
- `--profile cim`: emits field-based SPL (for the day you install the Sysmon TA /
  CIM). It is the *seam* toward pySigma.

## Usage

```bash
# See the SPL each rule would produce for the lab
python -m aidversary detections import --dir catalog/detections --profile rawtext

# Which catalog techniques already have a public rule and which are gaps
python -m aidversary detections coverage --dir catalog/detections
```

## Supported Sigma subset

`condition`: `and` / `or` / `not`, parentheses, and the quantifiers
`1 of sel*` / `all of sel*` / `all of them`. Field modifiers: `contains`,
`startswith`, `endswith`, `all` and simple equality. Anything left outside **is
not converted silently**: it is reported with its reason in the output.

The two `example_*.yml` files are **synthetic, self-authored** examples (not
copied from public sources), only so the command has something to convert
without your having to download anything.
