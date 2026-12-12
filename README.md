# ps5-to-larp-saves

A clean-room, zero-dependency Python CLI for converting decrypted PS5 `ASAV` v1 save containers (exported with [GarlicTransfer](https://github.com/earthonion/GarlicTransfer)) into the `ASAV` v2 container directory layout (`<slot>~<fnv1a64>/vN/{0, 1, manifest}`) used by LARP (`Larp\data\7952987A\`).

- **Zero required dependencies** — runs on Python 3.9+ standard library (automatically uses `cryptography` if installed for faster round-trip verification).
- **No proprietary assets or keys** — this repository contains no third-party data, binaries, or cryptographic constants. Users supply their own parameter file via `--params-file` (or the `ASAV_PARAMS_FILE` environment variable).
- **Round-trip integrity verification** — every converted container is checked against its header checksum, integrity trailer, and decompressed payload before output is written.

## Quick Start

### 1. Export decrypted PS5 saves with GarlicTransfer
Use [GarlicTransfer](https://github.com/earthonion/GarlicTransfer) to download and decrypt your PS5 saves. You can pass any of the following as input:
- an exported PS5 folder containing `sdimg_*` container subdirectories,
- a `.zip` archive of those subdirectories (such as `decrypted.zip`), or
- a single PS5 `ASAV` v1 / `SLAYER1` (`chives.dat`) file.

### 2. Convert PS5 saves to LARP format
```bash
python3 ps5_to_larp.py decrypted.zip --params-file /path/to/params.py -o 7952987A_larp_saves.zip
```

Or convert an unpacked PS5 folder directly into an output directory:
```bash
python3 ps5_to_larp.py ./PPSA01547 --params-file /path/to/params.py -o ./output_dir --format dir
```

You can also set `ASAV_PARAMS_FILE=/path/to/params.py` in your environment to omit `--params-file`.

Optional flags:
- `--slot-version N` — version subfolder name `vN` (default: `v1`).
- `--no-verify` — skip full round-trip payload verification (not recommended).

### 3. Installing into LARP
1. Close LARP completely and back up your existing `Larp\data\7952987A\saves\` folder.
2. Inside `Larp\data\7952987A\saves\0009000000000001\00000000-0000-0000-0000-00007952987a\`, remove or move any older `SARC*` slot folders while keeping existing `Player~*` and `SettingsProfileSettings~*` folders intact.
   - *Note:* LARP loads the highest-numbered `vN` directory inside each slot folder, so clearing older `SARC*` directories prevents an older `vN` folder from taking precedence over `v1`.
3. Copy or extract the generated `7952987A` folder into `Larp\data\`.

## Container Mapping

| PS5 Source (GarlicTransfer) | LARP Output Slot Container | Notes |
| --- | --- | --- |
| `sdimg_SAVEDATASARC0000/chives.dat` (or raw `ASAV`) | `SARC0000~f3a9b4e1a0576c96/v1/` | Manual slot 0 |
| `sdimg_SAVEDATASARC0001` … `SARC0014` | `SARCnnnn~<fnv1a64>/v1/` | All detected manual slots |
| `sdimg_sce_sdmemory/chives.dat` (or raw `memory.dat`) | `SARC0015~f3ad35e1a05a7da0/v1/` | Autosave slot (trimmed to stored size) |
| `sdimg_SAVEDATAPlayer`, `sdimg_SAVEDATASettingsProfileSettings` | *(skipped)* | Kept native to your LARP installation |

## Technical Overview

1. **Unwrap `SLAYER1` (`chives.dat`)**: Extracts the embedded PS5 `ASAV` payload when wrapped in a `SLAYER1\x00` header (or reads raw `ASAV` files directly) and trims trailing zero padding to the header's `stored` byte length.
2. **Update `ASAV` header (`v1` → `v2`)**: Updates the 32-bit container version field at offset `0x04` from `1` (PS5) to `2` (LARP) and recomputes the signed Jenkins one-at-a-time checksum (`seed = 0x4BF672ED`) at offset `0x160`.
3. **Recompute integrity trailer**: Recalculates the 32-byte two-stage SHA-256 midstate trailer over the updated header and unchanged payload bytes using user-provided state parameters.
4. **Emit LARP `vN` container files**: Writes each slot into `<slot>~<fnv1a64>/vN/` containing:
   - `0` — the converted `ASAV` v2 container
   - `1` — the 296-byte (`0x128`) companion metadata header with JOAAT checksums
   - `manifest` — length-prefixed UTF-8 descriptor strings (`<slot>`, `<slot>`, `Save Game Data`, `Save Game Header`)
5. **Verify**: Confirms that the converted container passes checksum, trailer, and payload round-trip checks with byte-identical decoded data.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Notice

This project is an independent, open-source format interoperability tool intended solely for backing up and migrating your own user-generated PS5 save data for use with LARP. It contains no proprietary code, copyrighted assets, or cryptographic keys, and is not affiliated with or endorsed by any third-party publisher or platform holder. Always keep backups of your original files.
