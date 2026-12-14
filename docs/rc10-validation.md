# RC10 before and after

| Operator task | RC9 | RC10 |
|---|---|---|
| Import recorded evidence | Create an operational JSON manifest with format, acquisition grouping, date, and SHA-256 per file. Convert PCAPNG externally. | Select ordinary files in the terminal or repeat `--evidence`. Content recognition, SHA-256, conservative grouping, target matching, and validation are automatic. Optional distro TShark processes selected captures offline, with a reported prefix on large inputs. |
| Preserve existing findings | Start another assessment or use a saved scope. | **Attach evidence** creates a target-bound offline child session with its own report and leaves the parent unchanged. |
| Compare equipment identity | Manually compare the report with engineering records. | The workbench compares nine fields against a separate target-bound engineering reference and records correct, incorrect, missing, conflicting and reference-missing outcomes. |
| Interpret public exposure | Review a bounded TCP observation. | A confirmed public TCP connection recommends reviewing the management access boundary. It establishes no automatic service or vulnerability claim. |

## Recorded evidence validation

The [public anonymized university HVAC archive](https://github.com/gkabasele/HVAC_Traces) contains a 23,391,480-byte capture from September 24, 2018. RC9 validation required a target-filtered slice, separate Wireshark exports and a manually prepared manifest for the scoped inputs. RC10 selected the original capture member. It detected PCAPNG content despite the filename, set an explicit 20,000-frame prefix, calculated the original digest, and invoked the Debian-packaged TShark dissector offline. The selected original, a separately supplied captured slice, and a field export each produced 999 TPKT rows for the published anonymized endpoint, grouped as one conservative traffic acquisition. The TPKT framing did not establish S7 application identity, hardware, firmware or protection on this truncated capture.

The [separate published S7 status trace](https://github.com/ITI/ICS-Security-Tools/tree/master/pcaps/s7) was reviewed offline. The selected exports carried a historical S7 decoder label. This corpus supplies no independent physical CPU or firmware data. The workbench does not promote simulator, documentary or imported assertions to a physical-device validation stamp.

Operator steps eliminated from the measured capture workflow include manual slicing or conversion, writing a manifest, typing formats and acquisition assignments, and computing file checksums. The same receipt group appears on the terminal and report. The equipment comparison is exercised against controlled local references. The operator’s physical validation remains pending because the workspace has no owned PLC or official independent export for one.

[Equipment workflow and outstanding test](physical-equipment-readiness.md).
