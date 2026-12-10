# Exploration — v1_smoke_elf (CWE-120)

## Binary
- arch: **AMD64** (64-bit), PIE: **False**, stack canary: **False**
- entry `main` @ 0x40117e
- sink  `vulnerable` @ 0x401146, ret(s): ['0x40117d']

## Stack / overflow
- sink stack frame: 32 bytes
- suggested overflow offset (fill before saved return): **32**
- suggested symbolic input length: **64**

## Input flow
- source: **argv1** -> `vulnerable` (strcpy of attacker-controlled argv[1] into a 16-byte stack buffer)

## Notes
No stack canary.
