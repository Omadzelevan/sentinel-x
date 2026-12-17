/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#05080d",
          900: "#0a0f17",
          850: "#0d1420",
          800: "#111a27",
          700: "#1a2636",
          600: "#263548",
        },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "sans-serif"],
        mono: ["Cascadia Code", "JetBrains Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 0 0 rgba(148, 163, 184, 0.08) inset, 0 18px 40px -24px rgba(0, 0, 0, 0.9)",
      },
    },
  },
  plugins: [],
};
