import './fonts.css'
import './theme.gateway.scss'

import { initTheme } from './index'

initTheme(name => {
    document.documentElement.setAttribute('data-bs-theme', name)
})
