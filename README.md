# local-pdf-redactor-forensic

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js CLI and pure-JavaScript forensic auditing engine for PDF documents. Inspects raw PDF bytes for hidden XMP XML metadata packets, `/Info` dictionary tags, unapplied `/Annots` overlay layers, selectable `BT...ET` text streams, and custom PII watchlist substrings, strips EXIF/APP markers from embedded JPEGs, and rebuilds clean raster-only `%PDF-1.4` containers with SHA-256 verification receipts.

- **Interactive Browser Canvas Redactor (`$0.00 USD`):** [Local Destructive PDF & Document Redactor](https://tools.universomaoai.com/tools/pdf-redactor/)

## Scope & Honest Technical Boundary

- This zero-dependency Node.js CLI audits raw PDF bytes, strips JPEG EXIF/APP segments, rebuilds embedded JPEG pages into clean metadata-stripped PDFs, and emits deterministic before-vs-after SHA-256 audit receipts with zero network calls.
- Interactive page-by-page black-box drawing and browser canvas rasterization run locally in the [browser redactor (`$0.00 USD`)](https://tools.universomaoai.com/tools/pdf-redactor/) or the Windows Offline Pack (`$29.00 USD`–`$79.00 USD`). Always visually inspect exported pages before external release.

## Quickstart

```bash
git clone https://github.com/maicolortz/local-pdf-redactor-forensic.git
cd local-pdf-redactor-forensic
node --test

# Run built-in forensic before-vs-after demo
node bin/cli.js --demo

# Emit machine-readable JSON audit receipt
node bin/cli.js --demo --json

# Audit any local PDF file with a custom watchlist
node bin/cli.js ./document.pdf --watchlist "900-12-3456,alex.mercer@example.com" --json

# Strip embedded JPEG metadata and rebuild a clean raster-only PDF
node bin/cli.js ./scanned.pdf --strip-out ./clean-verified.pdf
```

## Worked Output (`node bin/cli.js --demo`)

| Forensic Metric | Source Risk PDF (`2,990` bytes) | Rebuilt Clean PDF (`1,210` bytes) |
| :--- | ---: | ---: |
| **Pages Detected** | `2` | `2` |
| **XMP Metadata Packets (`<x:xmpmeta>`)** | `4` | `0` |
| **`/Info` Dictionary Tags** | `5` | `0` |
| **`/Annots` Overlay Entries** | `2` | `0` |
| **Selectable `BT...ET` Text Streams** | `2` | `0` |
| **Watchlist PII Hits** | `10` | `0` |
| **JPEG EXIF Segment Size** | `59` bytes | `35` bytes |
| **Verification Status** | `HIGH` risk | `CLEAN` (`PASS`) |

## Programmatic Node.js API

```javascript
const fs = require("node:fs");
const redactor = require("./src/index.js");

const rawBytes = new Uint8Array(fs.readFileSync("./document.pdf"));
const scan = redactor.scanPdfBytes(rawBytes, ["900-12-3456", "alex.mercer@example.com"]);
console.log({ riskLevel: scan.riskLevel, xmp: scan.xmpCount, textStreams: scan.textStreamCount });
```

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Byte-level PDF forensic scanner, JPEG EXIF stripper, raster PDF container builder, SHA-256 audit receipt |
| **Local Browser Redactor** | `$0.00 USD` | Interactive browser canvas black-box redaction (`connect-src 'none'`, zero file upload) |
| **Windows Offline Pack** | `$29.00 USD` – `$79.00 USD` | Standalone desktop offline workflow, batch verification receipts, and compliance templates |

- Launch the browser redactor or review Offline Pack details: [https://tools.universomaoai.com/tools/pdf-redactor/](https://tools.universomaoai.com/tools/pdf-redactor/)

## License

MIT License. See [LICENSE](./LICENSE).
