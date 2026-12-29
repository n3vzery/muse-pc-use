# muse-pc-use site

Static landing page, no build step, no analytics. Serve the folder over HTTP:

```sh
python3 -m http.server 8000 --directory site
```

The copy button is SL UI Library component `matte-copy`, variant `copy`,
installed complete under `components/copy/` (MIT, see the library license).
Palette is adapted through the component CSS variables only. The Pages
workflow stages only what the page loads (index, dashboard image, copy
button CSS/JS and its font) into the production bundle; the component
React examples and previews stay in the repo and are not shipped.

## Agentation (dev only)

Agentation is a React visual-feedback toolbar, so it is not shipped in this
static page and never reaches production. For local review sessions, mount it
in a React dev harness around the page preview:

```tsx
import { Agentation } from "agentation";

{process.env.NODE_ENV === "development" && (
  <Agentation endpoint="http://localhost:4747" />
)}
```

Live sync needs the MCP server running separately
(`npx -y agentation-mcp server`); without it, manual copy/paste mode keeps
feedback in the browser. License: PolyForm Shield 1.0.0, internal use.
