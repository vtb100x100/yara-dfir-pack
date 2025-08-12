# YARA DFIR Pack

Two defensive YARA rules for common in-memory threats.

## Files
- `rules/cobaltstrike_inmemory.yar`
- `rules/credential_dumping_strings.yar`

## Usage
```bash
yara -r rules/cobaltstrike_inmemory.yar /path/to/dumps
yara -r rules/credential_dumping_strings.yar /path/to/dumps
# With Volatility3
volatility3 -f memory.raw windows.yarascan.YaraScan --yara-rules rules/cobaltstrike_inmemory.yar
```
