import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

// Inter font (free, used in place of Orange's licensed font).
import '@fontsource/inter/400.css'
import '@fontsource/inter/500.css'
import '@fontsource/inter/600.css'
import '@fontsource/inter/700.css'

// ISEP theme (Boosted re-skinned with ISEP identity).
import './scss/isep-theme.scss'

// Boosted JavaScript plugins (dropdowns, modals, tooltips...).
import * as boosted from 'boosted'

import { BrowserRouter } from 'react-router-dom'
import App from './App.tsx'
import { ScanProvider } from './data/store'

// Keep a reference so the bundle is not tree-shaken away.
void boosted

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <ScanProvider>
        <App />
      </ScanProvider>
    </BrowserRouter>
  </StrictMode>,
)
