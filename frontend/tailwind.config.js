/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Pa55ive dark theme palette
        surface:  '#0f1117',
        panel:    '#161b27',
        border:   '#1e2535',
        muted:    '#8892a4',
        accent:   '#3b82f6',    // blue-500
        success:  '#22c55e',    // green-500
        warning:  '#f59e0b',    // amber-500
        danger:   '#ef4444',    // red-500
        critical: '#dc2626',    // red-600
      },
    },
  },
  plugins: [],
}
