"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const engine = require("../src/index.js");
const CLI_PATH = path.resolve(__dirname, "..", "bin", "cli.js");

test("stripJpegMetadata removes EXIF APP1 segments while preserving SOI/EOI markers", () => {
  const dirtyJpeg = engine.createMinimalExifJpeg();
  const cleanJpeg = engine.stripJpegMetadata(dirtyJpeg);
  assert.ok(cleanJpeg.length < dirtyJpeg.length, "Stripped JPEG should be smaller");
  assert.equal(cleanJpeg[0], 0xff);
  assert.equal(cleanJpeg[1], 0xd8);
  assert.equal(cleanJpeg[cleanJpeg.length - 2], 0xff);
  assert.equal(cleanJpeg[cleanJpeg.length - 1], 0xd9);
  assert.ok(!engine.bytesToLatin1(cleanJpeg).includes("Exif"));
});

test("buildNodeDemoPdf flags XMP, /Info, /Annots, BT/ET streams, and watchlist hits", () => {
  const demo = engine.buildNodeDemoPdf();
  const scan = engine.scanPdfBytes(demo.sourcePdfBytes, demo.watchlist);
  assert.equal(scan.isValidPdfHeader, true);
  assert.equal(scan.hasEof, true);
  assert.equal(scan.pageCountEstimate, 2);
  assert.ok(scan.xmpCount >= 1);
  assert.ok(scan.infoTagCount >= 4);
  assert.ok(scan.annotsCount >= 2);
  assert.ok(scan.textStreamCount >= 2);
  assert.ok(scan.watchlistHits.length >= 6);
  assert.equal(scan.riskLevel, "HIGH");
});

test("buildMinimalPdfFromJpegs produces clean raster-only PDF passing audit receipt", async () => {
  const demo = engine.buildNodeDemoPdf();
  const srcScan = engine.scanPdfBytes(demo.sourcePdfBytes, demo.watchlist);
  const cleanPages = demo.pages.map((p) => ({
    widthPx: p.widthPx,
    heightPx: p.heightPx,
    jpegBytes: engine.stripJpegMetadata(p.jpegBytes)
  }));
  const cleanBytes = engine.buildMinimalPdfFromJpegs(cleanPages);
  const outScan = engine.scanPdfBytes(cleanBytes, demo.watchlist);

  assert.equal(outScan.isValidPdfHeader, true);
  assert.equal(outScan.hasEof, true);
  assert.equal(outScan.xmpCount, 0);
  assert.equal(outScan.infoDictPresent, false);
  assert.equal(outScan.infoTagCount, 0);
  assert.equal(outScan.annotsCount, 0);
  assert.equal(outScan.textStreamCount, 0);
  assert.equal(outScan.watchlistHits.length, 0);
  assert.equal(outScan.riskLevel, "CLEAN");

  const receipt = engine.buildAuditReceipt({
    sourceFileName: demo.fileName,
    outputFileName: "clean.pdf",
    sourceSha256: await engine.sha256Hex(demo.sourcePdfBytes),
    outputSha256: await engine.sha256Hex(cleanBytes),
    pagesExported: cleanPages.length,
    redactionBoxesTotal: 8,
    watchlist: demo.watchlist,
    sourceScan: srcScan,
    outputScan: outScan
  });
  assert.equal(receipt.verification_status, "PASS");
  assert.equal(receipt.source_sha256.length, 64);
  assert.equal(receipt.output_sha256.length, 64);
});

test("CLI --demo, --demo --json, and real PDF file input work end-to-end", () => {
  const demoOut = execFileSync(process.execPath, [CLI_PATH, "--demo"], { encoding: "utf8" });
  assert.match(demoOut, /Verification:\s+PASS/);

  const demoJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--json"], { encoding: "utf8" })
  );
  assert.equal(demoJson.receipt.verification_status, "PASS");
  assert.equal(demoJson.receipt.output_scan.xmp_blocks, 0);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pdf-redactor-test-"));
  const inPdf = path.join(tmpDir, "risk.pdf");
  const outPdf = path.join(tmpDir, "rebuilt.pdf");
  try {
    const demo = engine.buildNodeDemoPdf();
    fs.writeFileSync(inPdf, Buffer.from(demo.sourcePdfBytes));
    const fileJson = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, inPdf, "--watchlist", "900-12-3456,Alex Mercer", "--strip-out", outPdf, "--json"],
        { encoding: "utf8" }
      )
    );
    assert.equal(fileJson.scan.riskLevel, "HIGH");
    assert.ok(fileJson.scan.watchlistHits.length >= 2);
    assert.equal(fileJson.rebuilt.receipt.verification_status, "PASS");
    assert.ok(fs.existsSync(outPdf));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
