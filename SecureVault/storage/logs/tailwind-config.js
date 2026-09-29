/* Tailwind Play CDN configuration.
 *
 * This lives in an external file rather than an inline <script> because the
 * Content-Security-Policy in app/__init__.py does not allow 'unsafe-inline'
 * for scripts. Keeping the policy strict is worth the extra file.
 *
 * The palette is defined once in static/style.css as CSS custom properties;
 * these names just make it addressable from Tailwind utilities.
 */
tailwind.config = {
  theme: {
    extend: {
      colors: {
        void: "#070B0F",
        panel: "#101A22",
        raised: "#16242E",
        edge: "#22323E",
        ink: "#DCE7EE",
        muted: "#7B93A4",
        signal: "#37C6FF", // primary / interactive
        sealed: "#2FD98B", // "encrypted" status
        warn: "#F5B544",
        danger: "#FF5F5F",
      },
      fontFamily: {
        sans: ['ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'Helvetica Neue', 'Arial', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'Liberation Mono', 'monospace'],
      },
    },
  },
};
