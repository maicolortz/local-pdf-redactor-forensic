#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("../src/index.js");

function printHelp() {
  console.log([
    "local-pdf-redactor-forensic — Offline byte-level PDF forensic & EXIF/raster verifier",
    "",
    "Usage:",
    "  local-pdf-redactor-forensic --demo [--json]",
    "  local-pdf-redactor-forensic <file.pdf> [--watchlist term1,term2] [--strip-out clean.pdf] [--json]",
    "",
    "Options:",
    "  --demo                Run forensic before-vs-after audit on a synthetic risk PDF",
    "  --watchlist <csv>     Comma-separated terms to scan inside raw PDF bytes",
    "  --strip-out <path>    Rebuild embedded JPEGs into a metadata-stripped raster-only PDF",
    "  --json                Emit machine-readable JSON to stdout",
    "  -h, --help            Show this help message",
    "",
    "Browser UI ($0.00 USD) & Windows Offline Pack ($29.00 USD - $79.00 USD):",
    "  https://tools.universomaoai.com/tools/pdf-redactor/"
  ].join("\n"));
}

function parseArgs(argv) {
  const opts = { demo: false, json: false, help: false, file: null, watchlist: null, stripOut: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") opts.demo = true;
    else if (a === "--json") opts.json = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--watchlist" && argv[i + 1]) opts.watchlist = argv[++i];
    else if (a === "--strip-out" && argv[i + 1]) opts.stripOut = argv[++i];
    else if (!a.startsWith("-") && !opts.file) opts.file = a;
    else {
      throw new Error("Unknown argument: " + a);
    }
  }
  return opts;
}

function formatDemoTable(receipt, jpegBeforeLen, jpegAfterLen) {
  const src = receipt.source_scan;
  const out = receipt.output_scan;
  return [
    "local-pdf-redactor-forensic — Demo Forensic Audit",
    "============================================================",
    "Source file:        " + receipt.source_file + " (" + src.byte_length + " bytes)",
    "Source SHA-256:     " + receipt.source_sha256,
    "Output file:        " + receipt.output_file + " (" + out.byte_length + " bytes)",
    "Output SHA-256:     " + receipt.output_sha256,
    "JPEG EXIF strip:    " + jpegBeforeLen + " bytes -> " + jpegAfterLen + " bytes",
    "Verification:       " + receipt.verification_status,
    "",
    "Metric                     | Source Risk PDF | Rebuilt Clean PDF",
    "---------------------------+-----------------+------------------",
    "Pages detected             | " + String(src.pages_detected).padEnd(15) + " | " + out.pages_detected,
    "XMP metadata packets       | " + String(src.xmp_blocks).padEnd(15) + " | " + out.xmp_blocks,
    "/Info dictionary tags      | " + String(src.info_tags_count).padEnd(15) + " | " + out.info_tags_count,
    "/Annots overlay entries    | " + String(src.annotations_count).padEnd(15) + " | " + out.annotations_count,
    "BT..ET text streams        | " + String(src.bt_et_text_streams).padEnd(15) + " | " + out.bt_et_text_streams,
    "Watchlist PII hits         | " + String(src.watchlist_hits_count).padEnd(15) + " | " + out.watchlist_hits_count,
    "Risk level                 | " + String(src.risk_level).padEnd(15) + " | " + out.risk_level,
    "",
    "Browser canvas redactor ($0.00 USD) & Offline Pack ($29.00 USD - $79.00 USD):",
    "  https://tools.universomaoai.com/tools/pdf-redactor/"
  ].join("\n");
}

function formatFileTable(filePath, sha256, scan, stripInfo) {
  const lines = [
    "local-pdf-redactor-forensic — File Forensic Scan",
    "============================================================",
    "File:               " + filePath,
    "Bytes:              " + scan.byteLength,
    "SHA-256:            " + sha256,
    "PDF Header / EOF:   " + scan.pdfVersion + " / " + (scan.hasEof ? "%%EOF present" : "missing %%EOF"),
    "Risk Level:         " + scan.riskLevel,
    "Pages Detected:     " + scan.pageCountEstimate,
    "XMP Packets:        " + scan.xmpCount,
    "/Info Tags:         " + scan.infoTagCount + (scan.infoTagsFound.length ? " (" + scan.infoTagsFound.map((t) => t.key).join(", ") + ")" : ""),
    "/Annots Layers:     " + scan.annotsCount,
    "BT..ET Text Blocks: " + scan.textStreamCount,
    "FlateDecode Count:  " + scan.flateStreamCount,
    "Embedded JPEGs:     " + scan.embeddedJpegCount,
    "PII Regex Matches:  " + scan.piiMatches.length,
    "Watchlist Matches:  " + scan.watchlistHits.length
  ];
  if (stripInfo) {
    lines.push("Rebuilt Clean PDF:  " + stripInfo.outputFile + " (" + stripInfo.receipt.verification_status + ")");
  }
  return lines.join("\n");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  if (opts.demo) {
    const demo = engine.buildNodeDemoPdf();
    const sourceScan = engine.scanPdfBytes(demo.sourcePdfBytes, demo.watchlist);
    const strippedPages = demo.pages.map((p) => ({
      widthPx: p.widthPx,
      heightPx: p.heightPx,
      jpegBytes: engine.stripJpegMetadata(p.jpegBytes)
    }));
    const cleanPdfBytes = engine.buildMinimalPdfFromJpegs(strippedPages);
    const outputScan = engine.scanPdfBytes(cleanPdfBytes, demo.watchlist);
    const sourceSha = await engine.sha256Hex(demo.sourcePdfBytes);
    const outputSha = await engine.sha256Hex(cleanPdfBytes);
    const receipt = engine.buildAuditReceipt({
      sourceFileName: demo.fileName,
      outputFileName: "demo-redacted-verified.pdf",
      sourceSha256: sourceSha,
      outputSha256: outputSha,
      pagesExported: strippedPages.length,
      redactionBoxesTotal: 8,
      watchlist: demo.watchlist,
      sourceScan,
      outputScan,
      networkMode: "offline-cli (zero network calls)"
    });
    const payload = {
      mode: "demo",
      jpeg_exif_bytes_before: demo.pages[0].jpegBytes.length,
      jpeg_exif_bytes_after: strippedPages[0].jpegBytes.length,
      receipt
    };
    if (opts.json) {
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.log(formatDemoTable(receipt, payload.jpeg_exif_bytes_before, payload.jpeg_exif_bytes_after));
    }
    return;
  }

  const absPath = path.resolve(opts.file);
  const rawBuf = fs.readFileSync(absPath);
  const rawBytes = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
  const watchlist = opts.watchlist
    ? opts.watchlist.split(",").map((s) => s.trim()).filter(Boolean)
    : [];
  const scan = engine.scanPdfBytes(rawBytes, watchlist);
  const sha = await engine.sha256Hex(rawBytes);

  let stripInfo = null;
  if (opts.stripOut) {
    if (!scan.embeddedJpegs || !scan.embeddedJpegs.length) {
      throw new Error("No embedded DCTDecode JPEG streams found to rebuild; rasterize pages in the browser tool first.");
    }
    const strippedPages = scan.embeddedJpegs.map((img) => ({
      widthPx: img.width || 1200,
      heightPx: img.height || 1553,
      jpegBytes: engine.stripJpegMetadata(img.bytes)
    }));
    const cleanBytes = engine.buildMinimalPdfFromJpegs(strippedPages);
    const outPath = path.resolve(opts.stripOut);
    fs.writeFileSync(outPath, Buffer.from(cleanBytes));
    const outScan = engine.scanPdfBytes(cleanBytes, watchlist);
    const outSha = await engine.sha256Hex(cleanBytes);
    const receipt = engine.buildAuditReceipt({
      sourceFileName: path.basename(absPath),
      outputFileName: path.basename(outPath),
      sourceSha256: sha,
      outputSha256: outSha,
      pagesExported: strippedPages.length,
      redactionBoxesTotal: 0,
      watchlist,
      sourceScan: scan,
      outputScan: outScan,
      networkMode: "offline-cli (zero network calls)"
    });
    stripInfo = { outputFile: outPath, receipt };
  }

  if (opts.json) {
    console.log(JSON.stringify({
      mode: "file",
      file: absPath,
      sha256: sha,
      scan: {
        byteLength: scan.byteLength,
        pdfVersion: scan.pdfVersion,
        isValidPdfHeader: scan.isValidPdfHeader,
        hasEof: scan.hasEof,
        pageCountEstimate: scan.pageCountEstimate,
        xmpCount: scan.xmpCount,
        infoDictPresent: scan.infoDictPresent,
        infoTagCount: scan.infoTagCount,
        infoTagsFound: scan.infoTagsFound,
        annotsCount: scan.annotsCount,
        redactAnnotCount: scan.redactAnnotCount,
        textStreamCount: scan.textStreamCount,
        flateStreamCount: scan.flateStreamCount,
        embeddedJpegCount: scan.embeddedJpegCount,
        piiMatches: scan.piiMatches,
        watchlistHits: scan.watchlistHits,
        riskLevel: scan.riskLevel
      },
      rebuilt: stripInfo
    }, null, 2));
  } else {
    console.log(formatFileTable(absPath, sha, scan, stripInfo));
  }
}

main().catch((err) => {
  console.error("Error:", err && err.message ? err.message : String(err));
  process.exit(1);
});
