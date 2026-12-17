# firmware/ —— 各机型 A 模块（子控制器固件）

- 目录内为解包出的 **A 模块**（D300 为 FR 512 KB；D600 / D7100 / D4 / D4S / Df 为 TX19A 1 MB）。
- **B 模块**（主控固件，7–25 MB/个）体积较大，放在本仓库的 Release 附件中：见 [Firmware B modules (A/B unpacked)](https://github.com/Pinksert/Nikon-DSLR-AF-P-Fujitsu-FR/releases/tag/firmware-B)。
- 由官方固件更新包（F-D300-V111W / F-D600-V1xxW / F-D7100-V1xxW / F-D4-V111W / F-D4S-V1xxW / F-DF-V1xxW 等）经 `tools/nikon_fw.py` 解包得到；仅供固件兼容性与互操作性研究。
- D600 1.04 的 A 与 1.03 相同（`a910010302.bin`）；D7100 1.05 的 A 与 1.04 相同（`a760m010400.bin`）。

| 文件 | 大小 (B) | MD5 |
|---|---|---|
| `D300/A3000111.bin` | 524290 | `ae320386b8a89f007a8e3e6961009894` |
| `D4/1.11/a720m011102.bin` | 1048578 | `396d7582caca16251f514c538a2e28dc` |
| `D4S/1.33/a1140_013201.bin` | 1048578 | `72186c8684ced146a2a5bd2d1365ed89` |
| `D600/1.02/a910010200.bin` | 1048578 | `b26fa174cecaab893ab2da207e86a3f5` |
| `D600/1.03/a910010302.bin` | 1048578 | `ed457e36e0f7f61da6acbdbbdd115d1a` |
| `D600/1.04/a910010302.bin` | 1048578 | `ed457e36e0f7f61da6acbdbbdd115d1a` |
| `D7100/1.03/a760m010300.bin` | 1048578 | `b22de9c1b5f1f5224865433113a7a56e` |
| `D7100/1.04/a760m010400.bin` | 1048578 | `1afdfcacd93f975ac04b7f5d2b28e7bb` |
| `D7100/1.05/a760m010400.bin` | 1048578 | `1afdfcacd93f975ac04b7f5d2b28e7bb` |
| `Df/1.03/a1020_010203.bin` | 1048578 | `38752da82218b54d8f876cef3225059a` |
