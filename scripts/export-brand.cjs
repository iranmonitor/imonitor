// Release artwork only. Node.js and Sharp are not required to run iMonitor.
const fs = require("node:fs");
const path = require("node:path");
const sharp = require("sharp");
const folder = path.resolve(__dirname, "../src/ui/brand");
const check = process.argv.includes("--check");
const source = fs.readFileSync(path.join(folder, "imonitor-wordmark.svg"), "utf8").replace(/\r\n/g, "\n");

function save(name, data) {
  const file = path.join(folder, name);
  if (!check) {
    fs.writeFileSync(file, data);
  } else if (name.endsWith(".svg")
    ? fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n") !== data
    : !fs.readFileSync(file).equals(data)) {
    throw new Error(`Re-export ${name}`);
  }
}

function png(svg, width) {
  return sharp(Buffer.from(svg), { density: 576 }).resize({ width }).png({ compressionLevel: 9 }).toBuffer();
}

function ico(images) {
  // ICONDIR followed by one ICONDIRENTRY for each embedded RGBA PNG.
  const table = Buffer.alloc(6 + 16 * images.length);
  table.writeUInt16LE(1, 2);
  table.writeUInt16LE(images.length, 4);
  let offset = table.length;
  images.forEach((image, i) => {
    const p = 6 + 16 * i;
    table[p] = image.readUInt32BE(16);
    table[p + 1] = image.readUInt32BE(20);
    table.writeUInt16LE(1, p + 4);
    table.writeUInt16LE(32, p + 6);
    table.writeUInt32LE(image.length, p + 8);
    table.writeUInt32LE(offset, p + 12);
    offset += image.length;
  });
  return Buffer.concat([table, ...images]);
}

async function main() {
  const match = source.match(/<g transform="translate\(0 2\)">\n([\s\S]*?)\n  <\/g>/);
  if (!match) throw new Error("Missing icon layer in source wordmark");
  const tile = match[1].replace(/^  /gm, "");
  const mark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" role="img" aria-labelledby="mark-title">
  <title id="mark-title">iMonitor</title>
${tile}
</svg>
`;
  const light = source.replace("#ECF6FB", "#0B2033");
  const mono = svg => svg.replace(/^ *<rect[^>]+>\n/m, "").replace(/#[0-9A-F]{6}/g, "#000000");
  save("imonitor-mark.svg", mark);
  save("imonitor-mark-mono.svg", mono(mark));
  save("imonitor-wordmark-light.svg", light);
  save("imonitor-wordmark-mono.svg", mono(source));
  for (const [name, svg] of [["imonitor-wordmark", source], ["imonitor-wordmark-light", light], ["imonitor-wordmark-mono", mono(source)]]) {
    save(`${name}.png`, await png(svg, 1230));
  }
  save("imonitor-mark.png", await png(mark, 512));
  save("imonitor-mark-mono.png", await png(mono(mark), 512));
  const sizes = [16, 32, 48];
  const icons = await Promise.all(sizes.map(size => png(mark, size)));
  save("favicon.ico", ico(icons));
  save("favicon-32.png", icons[1]);
  // Full bleed on platforms that supply their own icon masks.
  const app = mark.replace(' rx="24"', "").replace("  <path", '  <g transform="translate(4.8 4.8) scale(.9)"><path')
    .replace("</svg>", "</g></svg>");
  save("apple-touch-icon.png", await png(app, 180));
  save("icon-192.png", await png(app, 192));
  save("icon-512.png", await png(app, 512));
}

main().catch(error => { console.error(error); process.exitCode = 1; });
