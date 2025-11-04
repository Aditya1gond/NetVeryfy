# Phishware - URL Security Scanner

## Fixed Issues

### Problems Found:
1. ❌ **No HTML file** - React component had no entry point
2. ❌ **Missing dependencies** - React, ReactDOM, and icons weren't loaded
3. ❌ **window.storage API** - Was using browser extension API instead of localStorage
4. ❌ **Icon imports** - lucide-react doesn't work directly in browser without bundling

### Solutions Applied:
1. ✅ Created `index.html` with React CDN and Babel transpiler
2. ✅ Fixed storage API to use `localStorage` instead of `window.storage`
3. ✅ Created `icons.js` with browser-compatible SVG icon components
4. ✅ All dependencies now load from CDN (no build step required)

## How to Use

### Local Development:
```bash
# Navigate to NetVeryfi folder
cd NetVeryfi

# Start http-server (if you have it installed)
http-server

# Or use Python's built-in server
python -m http.server 8000

# Or use Node's http-server
npx http-server
```

Then open: `http://localhost:8080` (or port shown)

### GitHub Pages Deployment:

1. **Push to GitHub:**
   ```bash
   git add .
   git commit -m "Fixed React app for browser compatibility"
   git push origin main
   ```

2. **Enable GitHub Pages:**
   - Go to your repository Settings
   - Navigate to Pages section
   - Select source branch (usually `main`)
   - Select `/` (root) or `/docs` folder
   - Save

3. **Your site will be available at:**
   ```
   https://yourusername.github.io/repository-name/
   ```

## File Structure

```
NetVeryfi/
├── index.html      # Main HTML file (entry point)
├── icons.js        # SVG icon components (browser-compatible)
├── akira.js        # Main React component (Phishware app)
└── README.md       # This file
```

## Important Notes

- ✅ **No build step required** - Works directly in browser
- ✅ **All dependencies via CDN** - React, ReactDOM, TailwindCSS, Babel
- ✅ **localStorage** - Data persists in browser
- ✅ **GitHub Pages compatible** - Works as static site

## Browser Compatibility

- ✅ Chrome/Edge (modern versions)
- ✅ Firefox (modern versions)
- ✅ Safari (modern versions)
- ❌ Internet Explorer (not supported)

## Troubleshooting

If you see a blank page:
1. Open browser console (F12)
2. Check for JavaScript errors
3. Verify all files are in the same directory
4. Make sure `index.html` is in the root of your GitHub Pages folder

