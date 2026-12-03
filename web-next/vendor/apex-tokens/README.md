# @onixus/apex-tokens

APEX token package, maintained here until `onixus/apex-design` exists.
Brand values reproduced in unified-platform issue #117 are the source for
`tokens.json`. Generated files must never be edited directly. The package
has no runtime or generator dependencies.

## Consumers

Import `@onixus/apex-tokens/tokens.css` once for semantic CSS properties
(`--apex-bg-canvas`, `--apex-text-primary`, etc.), local fonts and print
light overrides. Set `data-theme="dark|light"` on the document element and
`.dark` alongside the dark value. Applications own preference storage,
system resolution and pre-paint initialization.

Tailwind v4: import `@onixus/apex-tokens/tailwind-v4.css` after Tailwind.
Examples: `bg-surface-1`, `text-text-primary`, `bg-accent`, `text-on-accent`,
`border-border-control`, `text-body-sm`, `font-mono`.

Tailwind v3: use `presets: [require('@onixus/apex-tokens/tailwind-v3')]` and
import tokens.css. RGB component variables enable opacity modifiers such
as `bg-accent/10`.

Native: include `apex_tokens.rs`; `dark::ACCENT` and `light::ACCENT` are RGB
`0xRRGGBB`. Layout, spacing, radii, typography sizes, fonts, z-index and
shadow descriptors are also generated. Resolve shadow color references
against the selected theme.

## Color roles and contrast

- Primary, secondary and muted text pass 4.5:1 on canvas, sunken, surface-1/2.
  Primary and secondary also pass on surface-3. The exact brandbook light
  muted/surface-3 pair is 4.41:1: **use secondary or primary on surface-3,
  including hover states**.
- Controls use `border-control`. `border-subtle` represents decorative
  dividers and cannot define accessible input boundaries.
- Status/severity foregrounds paired with opaque `*-subtle` backgrounds
  pass 4.5:1. Include an icon and word. `on-accent` is for solid accent
  buttons, while `accent` is for subtle backgrounds.
- Applying opacity changes contrast: test actual composited pairs.
- Fixed-order `viz-1` through `viz-8` identify chart categories, not normal
  text. Use textual labels and shapes as well as color.
- `overline` is 11px, with `font-mono uppercase` applied by the consumer.

## Development and downstream CI

```
cd design-system
npm run generate
npm run check
npm test
node scripts/check-colors.mjs ../web-console/src
npm pack --dry-run
```

The reusable checker takes application source roots and rejects color
literals (including named colors in CSS/style/SVG/arbitrary Tailwind contexts),
built-in palette utilities and black/white color utilities. Exclude
token sources/generated assets from the source roots. Missing paths, symlinks,
unsupported or empty source inputs, and violations fail CI. Each supplied root
must contain supported source files; symlink files/directories are rejected
explicitly to prevent zero-coverage success or cycles. Source strings, exported markup and inline styles are
checked too. Named-color checks inspect direct style values and leave computed
JavaScript expressions to component review; they do not evaluate code. Tests
bind generated output to JSON, reject malformed color
input and unscannable scopes, exercise the real CLI, calculate WCAG contrast for supported combinations and validate
vendored font hashes. These are not a complete visual/accessibility audit.

## Fonts

Inter Variable and JetBrains Mono Variable 5.3.0 are vendored from Fontsource
npm packages after SHA-512 tarball verification. Latin, Latin extended,
Cyrillic and Cyrillic extended subsets retain upstream unicode ranges.
Regular variable weights cover English and Russian. Font/license SHA-256
hashes and package tarball integrity are in `fonts/provenance.json`. Font
faces use relative local URLs without a network font service. Retain the
bundled SIL OFL 1.1 licenses on redistribution. Italic is browser synthesized.

## Versions and publication

Initial version: 0.1.0. Token removal, rename or semantic reassignment requires
a minor bump during 0.x (major after 1.0); additions/compatible corrections
use a patch. Update package.json, tokens.json and CHANGELOG, regenerate, then
run package and console gates.

Publication is a release action and has not been performed by this change.
After explicit release authorization, an owner with GitHub Packages write
permission can authenticate npm to `https://npm.pkg.github.com` with a locally
supplied GitHub token, then run `npm publish` from this directory. Never commit
or print credentials. publishConfig fixes the registry. Verify the resulting
version from an authenticated consumer before claiming publication complete.

When `onixus/apex-design` exists, move this directory intact, preserve package
name/version history, update repository metadata and replace monorepo imports
with the released package. This package makes no cross-product changes.
