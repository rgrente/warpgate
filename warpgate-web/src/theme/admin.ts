import '@fontsource/work-sans'
import './fonts.css'

import { initTheme, type ThemeFileName } from './index'

const styleElement = document.createElement('style')
document.head.appendChild(styleElement)

let loadSeq = 0

function loadAdminThemeFile(name: ThemeFileName) {
    if (name === 'dark') {
        return import('./theme.dark.scss?inline')
    }
    return import('./theme.light.scss?inline')
}

initTheme(async name => {
    const seq = ++loadSeq
    const theme = (await loadAdminThemeFile(name)).default
    if (seq === loadSeq) {
        styleElement.innerHTML = theme
    }
})
