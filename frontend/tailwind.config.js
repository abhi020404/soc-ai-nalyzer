export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#0B0F19',       // background deep space
          card: '#161F30',       // container dark slate
          border: '#243249',     // grid lines slate
          glow: '#00FF66',       // neon cyber green
          green: '#10B981',      // success green
          red: '#EF4444',        // critical alert red
          amber: '#F59E0B',      // warning amber
          blue: '#3B82F6',       // informational/WHOIS blue
          purple: '#8B5CF6',     // campaigns/actor purple
          lightBg: '#F8FAFC',    // light mode background
          lightCard: '#FFFFFF',  // light mode container
          lightBorder: '#E2E8F0' // light mode border
        }
      },
      fontFamily: {
        sans: ['Outfit', 'Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Courier New', 'monospace']
      },
      boxShadow: {
        'glow-green': '0 0 15px rgba(16, 185, 129, 0.2)',
        'glow-red': '0 0 15px rgba(239, 68, 68, 0.2)',
        'glow-amber': '0 0 15px rgba(245, 158, 11, 0.2)',
        'glow-blue': '0 0 15px rgba(59, 130, 246, 0.2)'
      }
    },
  },
  plugins: [],
}
