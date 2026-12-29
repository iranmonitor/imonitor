# iMonitor identity

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/ui/brand/imonitor-wordmark.svg">
  <img alt="iMonitor" src="../src/ui/brand/imonitor-wordmark-light.svg" width="246">
</picture>

The dot marks a node above the first stroke of the **i**. Two connected peaks form an **M** and suggest a live measurement trace. The mark works on its own in the sidebar and at favicon size.

## Artwork

Use the [vector files and raster exports](../src/ui/brand/) at their original aspect ratio. All lettering is drawn as outlines. No font, embedded script or external request is needed.

| Use | Files | Size |
| --- | --- | --- |
| Dark background | `imonitor-wordmark.svg`, `imonitor-wordmark.png` | 4.1∶1, PNG 1230 × 300 |
| Light background | `imonitor-wordmark-light.svg`, `imonitor-wordmark-light.png` | 4.1∶1, PNG 1230 × 300 |
| Compact navigation and browser tabs | `imonitor-mark.svg`, `imonitor-mark.png` | Square, PNG 512 × 512 |
| One-color printing | `imonitor-mark-mono`, `imonitor-wordmark-mono` | SVG and transparent PNG |
| Browser fallback | `favicon.ico`, `favicon-32.png` | 16, 32 and 48 px in ICO |
| Mobile and application launchers | `apple-touch-icon.png`, `icon-192.png`, `icon-512.png` | 180, 192 and 512 px with opaque edges |

The default palette pairs navy `#0B2033` with mint `#4CE2C1` for the line and sky blue `#65C5FF` for the node. The lettering uses `#ECF6FB` on dark backgrounds and navy on light backgrounds. On a narrow sidebar, show the square symbol and provide the product name as an accessible label. Preserve existing administrator-selected logos and favicons.

## Regenerating release assets

The editable master is [imonitor-wordmark.svg](../src/ui/brand/imonitor-wordmark.svg). Keep the first translated group as the icon layer. Use Node.js with Sharp available to the export script. The checked-in exports used Node.js 24, Sharp 0.35.5 and libvips 8.18.7. Other renderers can encode PNGs differently. Neither Node.js nor Sharp is required to build or serve the application.

```sh
node scripts/export-brand.cjs
node scripts/export-brand.cjs --check
```
