/* EXTW-02: Local Destructive PDF & Document Redactor Engine
 * Zero external dependencies. Runs locally in browser memory or Node.js.
 * Performs lossless Latin-1 byte forensics, JPEG metadata stripping,
 * destructive rasterized %PDF-1.4 generation, and before-vs-after audit proof. */
(function (root) {
  "use strict";

  var PDF_INFO_KEYS = [
    "/Author",
    "/Creator",
    "/Producer",
    "/Title",
    "/Subject",
    "/Keywords",
    "/CreationDate",
    "/ModDate"
  ];

  var DEFAULT_DEMO_WATCHLIST = [
    "900-12-3456",
    "alex.mercer@example.com",
    "ACCT-8842-9910",
    "$118,500.00 USD",
    "118,500.00",
    "jordan.blake@example.com",
    "ACCT-7731-4028",
    "$29,625.00 USD",
    "29,625.00",
    "Alex Mercer",
    "Jordan Blake"
  ];

  var PII_PATTERNS = [
    { kind: "ssn", label: "Synthetic/US SSN", rx: /\b\d{3}-\d{2}-\d{4}\b/g },
    { kind: "email", label: "Email address", rx: /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/g },
    { kind: "account", label: "Account identifier", rx: /\bACCT-\d{4}-\d{4}\b/gi },
    { kind: "currency", label: "Compensation / amount", rx: /\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?(?:\s*USD)?/g }
  ];

  function toUint8(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (Array.isArray(input)) return new Uint8Array(input);
    return new Uint8Array(0);
  }

  function bytesToLatin1(bytes) {
    var u = toUint8(bytes);
    var chunks = [];
    var step = 32768;
    for (var i = 0; i < u.length; i += step) {
      var slice = u.subarray(i, Math.min(i + step, u.length));
      chunks.push(String.fromCharCode.apply(null, slice));
    }
    return chunks.join("");
  }

  function latin1ToBytes(str) {
    var s = String(str || "");
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) {
      out[i] = s.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function concatUint8(arrays) {
    var total = 0;
    var i;
    for (i = 0; i < arrays.length; i++) total += arrays[i].length;
    var out = new Uint8Array(total);
    var pos = 0;
    for (i = 0; i < arrays.length; i++) {
      out.set(arrays[i], pos);
      pos += arrays[i].length;
    }
    return out;
  }

  function dataUrlToUint8(dataUrl) {
    var s = String(dataUrl || "");
    var comma = s.indexOf(",");
    var b64 = comma >= 0 ? s.slice(comma + 1) : s;
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;
    return out;
  }

  function uint8ToDataUrl(bytes, mime) {
    var u = toUint8(bytes);
    var chunks = [];
    var step = 32768;
    for (var i = 0; i < u.length; i += step) {
      chunks.push(String.fromCharCode.apply(null, u.subarray(i, Math.min(i + step, u.length))));
    }
    return "data:" + (mime || "image/jpeg") + ";base64," + btoa(chunks.join(""));
  }

  /* Strips APP1 (EXIF/XMP), APP2-APP15 (ICC/Adobe/IPTC), and COM segments from a JPEG.
   * Preserves SOI (FF D8), APP0 JFIF (FF E0), quantization/Huffman/SOF/DRI tables,
   * and the entropy-coded SOS scan data through EOI (FF D9). */
  function stripJpegMetadata(raw) {
    var u = toUint8(raw);
    if (u.length < 4 || u[0] !== 0xff || u[1] !== 0xd8) return u;
    var parts = [u.subarray(0, 2)];
    var pos = 2;
    var strippedCount = 0;
    while (pos + 1 < u.length) {
      if (u[pos] !== 0xff) {
        parts.push(u.subarray(pos));
        break;
      }
      while (pos < u.length && u[pos] === 0xff) pos++;
      if (pos >= u.length) break;
      var marker = u[pos];
      var markerStart = pos - 1;
      pos++;

      if (marker === 0xd9) {
        parts.push(new Uint8Array([0xff, 0xd9]));
        break;
      }
      if (marker === 0xda) {
        parts.push(u.subarray(markerStart));
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        parts.push(new Uint8Array([0xff, marker]));
        continue;
      }
      if (pos + 1 >= u.length) break;
      var segLen = (u[pos] << 8) | u[pos + 1];
      if (segLen < 2 || pos + segLen > u.length) {
        parts.push(u.subarray(markerStart));
        break;
      }
      var segEnd = pos + segLen;
      var isMetadata = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
      if (isMetadata) {
        strippedCount++;
      } else {
        parts.push(u.subarray(markerStart, segEnd));
      }
      pos = segEnd;
    }
    if (strippedCount === 0) return u;
    return concatUint8(parts);
  }

  function findByteSequence(haystack, needle, fromIdx) {
    var start = fromIdx || 0;
    var nLen = needle.length;
    if (nLen === 0) return -1;
    var limit = haystack.length - nLen;
    for (var i = start; i <= limit; i++) {
      var matched = true;
      for (var j = 0; j < nLen; j++) {
        if (haystack[i + j] !== needle[j]) {
          matched = false;
          break;
        }
      }
      if (matched) return i;
    }
    return -1;
  }

  function extractStreamRanges(rawBytes, latinText) {
    var ranges = [];
    var idx = 0;
    var streamToken = /stream(?:\r\n|\n|\r)/g;
    var m;
    while ((m = streamToken.exec(latinText)) !== null) {
      var prevEndObj = latinText.lastIndexOf("endobj", m.index);
      var headerStart = prevEndObj >= 0 ? prevEndObj + 6 : Math.max(0, m.index - 400);
      var headerChunk = latinText.slice(headerStart, m.index);
      var dataStart = m.index + m[0].length;
      var endIdx = latinText.indexOf("endstream", dataStart);
      if (endIdx < 0) break;
      var dataEnd = endIdx;
      while (dataEnd > dataStart && (rawBytes[dataEnd - 1] === 0x0a || rawBytes[dataEnd - 1] === 0x0d)) {
        dataEnd--;
      }
      var isDct = /\/Filter\s*(?:\[\s*)?\/DCTDecode\b/.test(headerChunk);
      var isFlate = /\/Filter\s*(?:\[\s*)?\/FlateDecode\b/.test(headerChunk);
      var widthMatch = /\/Width\s+(\d+)/.exec(headerChunk);
      var heightMatch = /\/Height\s+(\d+)/.exec(headerChunk);
      var lengthMatch = /\/Length\s+(\d+)/.exec(headerChunk);
      var declaredLen = lengthMatch ? parseInt(lengthMatch[1], 10) : -1;
      if (declaredLen > 0 && dataStart + declaredLen <= endIdx) {
        dataEnd = dataStart + declaredLen;
      }
      ranges.push({
        start: dataStart,
        end: dataEnd,
        isDct: isDct,
        isFlate: isFlate,
        width: widthMatch ? parseInt(widthMatch[1], 10) : 0,
        height: heightMatch ? parseInt(heightMatch[1], 10) : 0,
        header: headerChunk
      });
      idx = endIdx + 9;
      streamToken.lastIndex = idx;
    }
    return ranges;
  }

  function stripDctStreamsFromText(latinText, streamRanges) {
    if (!streamRanges.length) return latinText;
    var out = [];
    var cursor = 0;
    for (var i = 0; i < streamRanges.length; i++) {
      var r = streamRanges[i];
      if (!r.isDct) continue;
      if (r.start > cursor) out.push(latinText.slice(cursor, r.start));
      out.push(" ");
      cursor = Math.max(cursor, r.end);
    }
    if (cursor < latinText.length) out.push(latinText.slice(cursor));
    return out.join("");
  }

  function extractEmbeddedJpegs(rawBytes, streamRanges) {
    var u = toUint8(rawBytes);
    var jpegs = [];
    for (var i = 0; i < streamRanges.length; i++) {
      var r = streamRanges[i];
      if (!r.isDct) continue;
      var slice = u.subarray(r.start, r.end);
      var soi = findByteSequence(slice, [0xff, 0xd8], 0);
      if (soi >= 0) {
        slice = slice.subarray(soi);
      }
      if (slice.length > 4 && slice[0] === 0xff && slice[1] === 0xd8) {
        jpegs.push({
          index: jpegs.length + 1,
          width: r.width || 0,
          height: r.height || 0,
          jpegBytes: new Uint8Array(slice)
        });
      }
    }
    return jpegs;
  }

  function parsePdfInfoValue(text, key) {
    var escaped = key.replace("/", "\\/");
    var rx = new RegExp(escaped + "\\s*\\(([^)]*)\\)");
    var m = rx.exec(text);
    return m ? m[1].trim() : "";
  }

  function uniqueStrings(list) {
    var seen = {};
    var out = [];
    for (var i = 0; i < list.length; i++) {
      var v = String(list[i] || "").trim();
      if (!v) continue;
      var k = v.toLowerCase();
      if (seen[k]) continue;
      seen[k] = true;
      out.push(v);
    }
    return out;
  }

  function countMatches(text, rx) {
    var re = new RegExp(rx.source, rx.flags.indexOf("g") >= 0 ? rx.flags : rx.flags + "g");
    var c = 0;
    while (re.exec(text) !== null) c++;
    return c;
  }

  function maskSnippet(value) {
    var s = String(value || "");
    if (s.length <= 4) return "****";
    return s.slice(0, 2) + "***" + s.slice(-2);
  }

  /* Forensic raw-byte scanner for PDF documents (source audit and output proof). */
  function scanPdfBytes(rawInput, extraWatchlist) {
    var u = toUint8(rawInput);
    var latin = bytesToLatin1(u);
    var headerMatch = /^%PDF-(\d\.\d)/.exec(latin.slice(0, 16));
    var hasEof = /%%EOF\s*$/.test(latin.slice(Math.max(0, latin.length - 64)));
    var streamRanges = extractStreamRanges(u, latin);
    var textOnly = stripDctStreamsFromText(latin, streamRanges);

    var pageMatches = countMatches(textOnly, /\/Type\s*\/Page(?![sA-Za-z])/g);
    var xmpCount = countMatches(latin, /<x:xmpmeta\b|xmpmeta/gi) + countMatches(textOnly, /\/Metadata\b/g);
    var infoDictPresent = /\/Info\s+\d+\s+\d+\s+R\b/.test(textOnly);

    var infoTagsFound = [];
    var k;
    for (k = 0; k < PDF_INFO_KEYS.length; k++) {
      var key = PDF_INFO_KEYS[k];
      var keyRx = new RegExp(key.replace("/", "\\/") + "(?![A-Za-z])", "g");
      var hits = countMatches(textOnly, keyRx);
      if (hits > 0) {
        infoTagsFound.push({
          key: key,
          count: hits,
          sample: parsePdfInfoValue(textOnly, key)
        });
      }
    }

    var annotsCount = countMatches(textOnly, /\/Annots\b/g);
    var redactAnnotCount = countMatches(textOnly, /\/Subtype\s*\/Redact\b/g);
    var textStreamBlocks = textOnly.match(/(?<![A-Za-z0-9])BT\s[\s\S]*?\sET(?![A-Za-z0-9])/g) || [];
    var flateStreamCount = 0;
    for (k = 0; k < streamRanges.length; k++) {
      if (streamRanges[k].isFlate) flateStreamCount++;
    }

    var embeddedJpegs = extractEmbeddedJpegs(u, streamRanges);

    var piiMatches = [];
    var seenPii = {};
    for (k = 0; k < PII_PATTERNS.length; k++) {
      var p = PII_PATTERNS[k];
      var rx = new RegExp(p.rx.source, p.rx.flags);
      var m;
      while ((m = rx.exec(textOnly)) !== null) {
        var val = m[0];
        var sig = p.kind + ":" + val.toLowerCase();
        if (!seenPii[sig]) {
          seenPii[sig] = true;
          piiMatches.push({ kind: p.kind, label: p.label, value: val, masked: maskSnippet(val) });
        }
      }
    }

    var watchlist = uniqueStrings(extraWatchlist || []);
    var watchlistHits = [];
    var fullLower = latin.toLowerCase();
    for (k = 0; k < watchlist.length; k++) {
      var term = watchlist[k];
      if (fullLower.indexOf(term.toLowerCase()) >= 0) {
        watchlistHits.push(term);
      }
    }

    var totalInfoTags = infoTagsFound.reduce(function (acc, item) { return acc + item.count; }, 0);
    var riskScore = 0;
    if (textStreamBlocks.length > 0) riskScore += 3;
    if (xmpCount > 0) riskScore += 2;
    if (totalInfoTags > 0 || infoDictPresent) riskScore += 2;
    if (annotsCount > 0) riskScore += 2;
    if (redactAnnotCount > 0) riskScore += 2;
    if (piiMatches.length > 0 || watchlistHits.length > 0) riskScore += 3;
    if (flateStreamCount > 0 && embeddedJpegs.length === 0) riskScore += 1;

    var riskLevel = "CLEAN";
    if (riskScore >= 5) riskLevel = "HIGH";
    else if (riskScore >= 2) riskLevel = "MEDIUM";
    else if (riskScore === 1) riskLevel = "LOW";

    return {
      byteLength: u.length,
      pdfVersion: headerMatch ? headerMatch[1] : "",
      isValidPdfHeader: Boolean(headerMatch),
      hasEof: hasEof,
      pageCountEstimate: Math.max(pageMatches, embeddedJpegs.length),
      xmpCount: xmpCount,
      infoDictPresent: infoDictPresent,
      infoTagsFound: infoTagsFound,
      infoTagCount: totalInfoTags,
      annotsCount: annotsCount,
      redactAnnotCount: redactAnnotCount,
      textStreamCount: textStreamBlocks.length,
      flateStreamCount: flateStreamCount,
      embeddedJpegCount: embeddedJpegs.length,
      embeddedJpegs: embeddedJpegs,
      hasVectorOnlyContent: Boolean(headerMatch) && embeddedJpegs.length === 0,
      piiMatches: piiMatches,
      watchlistHits: watchlistHits,
      riskLevel: riskLevel
    };
  }

  /* Builds a clean, valid %PDF-1.4 binary strictly from rasterized JPEG page images.
   * Zero BT/ET text operators, zero fonts, zero /Annots, zero XMP, zero /Info dict. */
  function buildMinimalPdfFromJpegs(pages) {
    if (!pages || !pages.length) {
      throw new Error("No pages supplied for PDF export.");
    }
    var parts = [];
    var offsets = [0];
    var bytePos = 0;

    function pushBytes(b) {
      parts.push(b);
      bytePos += b.length;
    }

    function pushStr(s) {
      pushBytes(latin1ToBytes(s));
    }

    function startObj(id) {
      offsets[id] = bytePos;
      pushStr(id + " 0 obj\n");
    }

    function endObj() {
      pushStr("\nendobj\n");
    }

    pushBytes(new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

    var pageObjIds = [];
    var nextId = 3;
    var prepared = pages.map(function (pg, idx) {
      var cleanJpeg = stripJpegMetadata(pg.jpegBytes);
      var wPx = Math.max(1, Math.round(pg.widthPx || 1200));
      var hPx = Math.max(1, Math.round(pg.heightPx || 1553));
      var wPt = Number((pg.widthPt || 612).toFixed(2));
      var hPt = Number((pg.heightPt || (612 * (hPx / wPx))).toFixed(2));
      var imgId = nextId++;
      var contentId = nextId++;
      var pageId = nextId++;
      pageObjIds.push(pageId);
      return {
        name: "Im" + (idx + 1),
        jpeg: cleanJpeg,
        wPx: wPx,
        hPx: hPx,
        wPt: wPt,
        hPt: hPt,
        imgId: imgId,
        contentId: contentId,
        pageId: pageId
      };
    });

    startObj(1);
    pushStr("<< /Type /Catalog /Pages 2 0 R >>");
    endObj();

    startObj(2);
    pushStr("<< /Type /Pages /Kids [ " + pageObjIds.map(function (id) { return id + " 0 R"; }).join(" ") + " ] /Count " + pageObjIds.length + " >>");
    endObj();

    for (var i = 0; i < prepared.length; i++) {
      var p = prepared[i];
      startObj(p.imgId);
      pushStr(
        "<< /Type /XObject /Subtype /Image /Width " + p.wPx +
        " /Height " + p.hPx +
        " /ColorSpace /DeviceRGB /BitsPerComponent 8" +
        " /Filter /DCTDecode /Length " + p.jpeg.length + " >>\nstream\n"
      );
      pushBytes(p.jpeg);
      pushStr("\nendstream");
      endObj();

      var drawCmd = "q\n" + p.wPt + " 0 0 " + p.hPt + " 0 0 cm\n/" + p.name + " Do\nQ\n";
      var drawBytes = latin1ToBytes(drawCmd);
      startObj(p.contentId);
      pushStr("<< /Length " + drawBytes.length + " >>\nstream\n");
      pushBytes(drawBytes);
      pushStr("endstream");
      endObj();

      startObj(p.pageId);
      pushStr(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + p.wPt + " " + p.hPt + "]" +
        " /Resources << /XObject << /" + p.name + " " + p.imgId + " 0 R >> >>" +
        " /Contents " + p.contentId + " 0 R >>"
      );
      endObj();
    }

    var totalObjects = nextId;
    var xrefPos = bytePos;
    pushStr("xref\n0 " + totalObjects + "\n");
    pushStr("0000000000 65535 f \n");
    for (var objId = 1; objId < totalObjects; objId++) {
      var off = String(offsets[objId] || 0);
      while (off.length < 10) off = "0" + off;
      pushStr(off + " 00000 n \n");
    }
    pushStr("trailer\n<< /Size " + totalObjects + " /Root 1 0 R >>\nstartxref\n" + xrefPos + "\n%%EOF\n");
    return concatUint8(parts);
  }

  /* Builds a deliberately risky sample PDF containing embedded XMP, /Info dict,
   * /Annots overlay, uncompressed BT...ET text layer, and JPEG page streams.
   * Used for the 1-Click HR/Legal Demo and automated forensic self-tests. */
  function buildDirtyDemoPdf(pages, piiLinesByPage) {
    var parts = [];
    var offsets = [0];
    var bytePos = 0;

    function pushBytes(b) {
      parts.push(b);
      bytePos += b.length;
    }

    function pushStr(s) {
      pushBytes(latin1ToBytes(s));
    }

    function startObj(id) {
      offsets[id] = bytePos;
      pushStr(id + " 0 obj\n");
    }

    function endObj() {
      pushStr("\nendobj\n");
    }

    function escPdfStr(s) {
      return String(s || "").replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
    }

    pushBytes(new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

    var xmpBody =
      "<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?>\n" +
      "<x:xmpmeta xmlns:x='adobe:ns:meta/'>\n" +
      "  <rdf:RDF xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#'>\n" +
      "    <rdf:Description rdf:about=''>\n" +
      "      <dc:creator>Alex Mercer — alex.mercer@example.com</dc:creator>\n" +
      "      <dc:subject>HR Separation SSN 900-12-3456 ACCT-8842-9910</dc:subject>\n" +
      "    </rdf:Description>\n" +
      "  </rdf:RDF>\n" +
      "</x:xmpmeta>\n" +
      "<?xpacket end='w'?>\n";
    var xmpBytes = latin1ToBytes(xmpBody);

    var nextId = 5;
    var pageObjIds = [];
    var prepared = pages.map(function (pg, idx) {
      var imgId = nextId++;
      var contentId = nextId++;
      var annotId = nextId++;
      var pageId = nextId++;
      pageObjIds.push(pageId);
      return {
        name: "Im" + (idx + 1),
        jpeg: toUint8(pg.jpegBytes),
        wPx: pg.widthPx,
        hPx: pg.heightPx,
        wPt: 612,
        hPt: Number((612 * (pg.heightPx / pg.widthPx)).toFixed(2)),
        lines: (piiLinesByPage && piiLinesByPage[idx]) || [],
        imgId: imgId,
        contentId: contentId,
        annotId: annotId,
        pageId: pageId
      };
    });

    startObj(1);
    pushStr("<< /Type /Catalog /Pages 2 0 R /Metadata 3 0 R >>");
    endObj();

    startObj(2);
    pushStr("<< /Type /Pages /Kids [ " + pageObjIds.map(function (id) { return id + " 0 R"; }).join(" ") + " ] /Count " + pageObjIds.length + " >>");
    endObj();

    startObj(3);
    pushStr("<< /Type /Metadata /Subtype /XML /Length " + xmpBytes.length + " >>\nstream\n");
    pushBytes(xmpBytes);
    pushStr("endstream");
    endObj();

    startObj(4);
    pushStr(
      "<< /Author (Alex Mercer - HR Separation) /Creator (Legacy Desktop Office)" +
      " /Producer (Simulated Risk Sample PDF) /Title (Confidential Separation Summary)" +
      " /Keywords (900-12-3456 alex.mercer@example.com ACCT-8842-9910) >>"
    );
    endObj();

    for (var i = 0; i < prepared.length; i++) {
      var p = prepared[i];
      startObj(p.imgId);
      pushStr(
        "<< /Type /XObject /Subtype /Image /Width " + p.wPx +
        " /Height " + p.hPx +
        " /ColorSpace /DeviceRGB /BitsPerComponent 8" +
        " /Filter /DCTDecode /Length " + p.jpeg.length + " >>\nstream\n"
      );
      pushBytes(p.jpeg);
      pushStr("\nendstream");
      endObj();

      var textOps = ["BT", "/F1 10 Tf"];
      for (var ln = 0; ln < p.lines.length; ln++) {
        textOps.push("1 0 0 1 72 " + (720 - ln * 16) + " Tm (" + escPdfStr(p.lines[ln]) + ") Tj");
      }
      textOps.push("ET");
      var contentStr = "q\n" + p.wPt + " 0 0 " + p.hPt + " 0 0 cm\n/" + p.name + " Do\nQ\n" + textOps.join("\n") + "\n";
      var contentBytes = latin1ToBytes(contentStr);

      startObj(p.contentId);
      pushStr("<< /Length " + contentBytes.length + " >>\nstream\n");
      pushBytes(contentBytes);
      pushStr("endstream");
      endObj();

      startObj(p.annotId);
      pushStr("<< /Type /Annot /Subtype /Highlight /Rect [72 600 320 620] /Contents (Unapplied visual mask — underlying text remains selectable: " + escPdfStr(p.lines[0] || "sample") + ") >>");
      endObj();

      startObj(p.pageId);
      pushStr(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + p.wPt + " " + p.hPt + "]" +
        " /Resources << /XObject << /" + p.name + " " + p.imgId + " 0 R >> >>" +
        " /Annots [ " + p.annotId + " 0 R ]" +
        " /Contents " + p.contentId + " 0 R >>"
      );
      endObj();
    }

    var totalObjects = nextId;
    var xrefPos = bytePos;
    pushStr("xref\n0 " + totalObjects + "\n");
    pushStr("0000000000 65535 f \n");
    for (var objId = 1; objId < totalObjects; objId++) {
      var off = String(offsets[objId] || 0);
      while (off.length < 10) off = "0" + off;
      pushStr(off + " 00000 n \n");
    }
    pushStr("trailer\n<< /Size " + totalObjects + " /Root 1 0 R /Info 4 0 R >>\nstartxref\n" + xrefPos + "\n%%EOF\n");
    return concatUint8(parts);
  }


  /* Minimal valid baseline JPEG wrapped with synthetic EXIF APP1 metadata
   * so Node.js CLI demo and tests verify JPEG metadata stripping without DOM canvas. */
  function createMinimalExifJpeg() {
    return new Uint8Array([
      0xff, 0xd8,
      0xff, 0xe1, 0x00, 0x16,
      0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
      0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0xff, 0xdb, 0x00, 0x05, 0x00, 0x01, 0x01,
      0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
      0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x00,
      0xff, 0xd9
    ]);
  }

  function buildNodeDemoPdf() {
    var jpeg1 = createMinimalExifJpeg();
    var jpeg2 = createMinimalExifJpeg();
    var page1Lines = [
      "EMPLOYEE NAME Alex Mercer",
      "SOCIAL SECURITY NO. 900-12-3456",
      "CORPORATE EMAIL alex.mercer@example.com",
      "PAYROLL ACCOUNT ACCT-8842-9910",
      "ANNUAL BASE SALARY $118,500.00 USD"
    ];
    var page2Lines = [
      "BENEFICIARY EMAIL jordan.blake@example.com",
      "ESCROW REFERENCE ACCT-7731-4028",
      "SEVERANCE ALLOCATION $29,625.00 USD"
    ];
    var pages = [
      { jpegBytes: jpeg1, widthPx: 1200, heightPx: 1553 },
      { jpegBytes: jpeg2, widthPx: 1200, heightPx: 1553 }
    ];
    return {
      fileName: "demo-hr-separation-risk.pdf",
      pages: pages,
      watchlist: DEFAULT_DEMO_WATCHLIST.slice(),
      sourcePdfBytes: buildDirtyDemoPdf(pages, [page1Lines, page2Lines])
    };
  }

  function bytesToHex(buf) {
    var u = toUint8(buf);
    var hex = "";
    for (var i = 0; i < u.length; i++) {
      var h = u[i].toString(16);
      hex += h.length === 1 ? "0" + h : h;
    }
    return hex;
  }

  function sha256Hex(rawInput) {
    var u = toUint8(rawInput);
    if (root.crypto && root.crypto.subtle && typeof root.crypto.subtle.digest === "function") {
      return root.crypto.subtle.digest("SHA-256", u).then(bytesToHex);
    }
    try {
      var nodeCrypto = require("node:crypto");
      return Promise.resolve(nodeCrypto.createHash("sha256").update(u).digest("hex"));
    } catch (_e) {
      return Promise.resolve("");
    }
  }

  function sanitizeScanSummary(scan) {
    if (!scan) return null;
    return {
      byte_length: scan.byteLength,
      pdf_version: scan.pdfVersion,
      valid_pdf_header: scan.isValidPdfHeader,
      has_eof: scan.hasEof,
      pages_detected: scan.pageCountEstimate,
      xmp_blocks: scan.xmpCount,
      info_dict_present: scan.infoDictPresent,
      info_tags_count: scan.infoTagCount,
      info_tags_keys: (scan.infoTagsFound || []).map(function (t) { return t.key; }),
      annotations_count: scan.annotsCount,
      redact_annotations_count: scan.redactAnnotCount,
      bt_et_text_streams: scan.textStreamCount,
      flate_streams: scan.flateStreamCount,
      embedded_jpegs: scan.embeddedJpegCount,
      pii_pattern_matches: (scan.piiMatches || []).length,
      watchlist_hits_count: (scan.watchlistHits || []).length,
      risk_level: scan.riskLevel
    };
  }

  function buildAuditReceipt(info) {
    var outScan = info.outputScan;
    var pass = Boolean(
      outScan &&
      outScan.isValidPdfHeader &&
      outScan.hasEof &&
      outScan.textStreamCount === 0 &&
      outScan.xmpCount === 0 &&
      !outScan.infoDictPresent &&
      outScan.infoTagCount === 0 &&
      outScan.annotsCount === 0 &&
      outScan.watchlistHits.length === 0
    );
    return {
      schema_version: "extw02-audit-v1",
      tool: "EXTW-02 Local Destructive PDF & Document Redactor",
      generated_at_iso: new Date().toISOString(),
      network_mode: info.networkMode || "offline-local (zero network calls)",
      source_file: info.sourceFileName || "",
      output_file: info.outputFileName || "redacted-verified.pdf",
      source_sha256: info.sourceSha256 || "",
      output_sha256: info.outputSha256 || "",
      pages_exported: info.pagesExported || 0,
      redaction_boxes_total: info.redactionBoxesTotal || 0,
      watchlist_terms_checked: (info.watchlist || []).length,
      source_scan: sanitizeScanSummary(info.sourceScan),
      output_scan: sanitizeScanSummary(outScan),
      verification_status: pass ? "PASS" : "REVIEW",
      honest_scope_note:
        "Byte-level audit confirms structural PDF markers, metadata tags, annotations, BT/ET text streams outside image data, and watchlist substrings. Visually inspect every exported page before external release."
    };
  }

  var api = {
    DEFAULT_DEMO_WATCHLIST: DEFAULT_DEMO_WATCHLIST,
    bytesToLatin1: bytesToLatin1,
    latin1ToBytes: latin1ToBytes,
    stripJpegMetadata: stripJpegMetadata,
    scanPdfBytes: scanPdfBytes,
    buildMinimalPdfFromJpegs: buildMinimalPdfFromJpegs,
    buildDirtyDemoPdf: buildDirtyDemoPdf,
    createMinimalExifJpeg: createMinimalExifJpeg,
    buildNodeDemoPdf: buildNodeDemoPdf,
    uint8ToDataUrl: uint8ToDataUrl,
    dataUrlToUint8: dataUrlToUint8,
    sha256Hex: sha256Hex,
    buildAuditReceipt: buildAuditReceipt
  };

  root.PdfRedactorEngine = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
