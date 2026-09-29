/* Tailwind Play CDN configuration.
 *
 * External file rather than an inline <script>, because the CSP in
 * app/__init__.py does not allow 'unsafe-inline' for scripts and that is
 * worth more than the convenience.
 *
 * The palette is defined once in static/style.css as CSS custom properties;
 * these names only make it addressable from Tailwind utilities.
 */
tailwind.config = {
  theme: {
    extend: {
      colors: {
        bg: "#050505",
        panel: "#0d0e0c",
        panel2: "#121310",
        line: "#2c2616",
        lineHot: "#514012",
        amber: "#ffb000",
        amberDim: "#9c6f06",
        tactical: "#46e07a",
        alert: "#ff3b2f",
        ink: "#e8e2d1",
        muted: "#8b8271",
      },
      fontFamily: {
        // Monospace is the default: everything on this interface is a readout.
        sans: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'DejaVu Sans Mono', 'monospace'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'DejaVu Sans Mono', 'monospace'],
      },
    },
  },
};
