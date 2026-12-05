/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        shield: {
          bg: "#0F172A",
          panel: "#1E293B",
          line: "#334155",
          text: "#E2E8F0",
          muted: "#94A3B8",
          accent: "#2563EB",
          good: "#16A34A",
          warn: "#CA8A04",
          bad: "#DC2626",
        },
      },
    },
  },
  plugins: [],
};
