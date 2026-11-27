/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#060c18',
          surface: '#0c1526',
          card: '#111c32',
          border: '#1e2d4a',
          accent: '#06b6d4',
          blue: '#3b82f6',
        },
      },
    },
  },
  plugins: [],
};
