import { get, writable } from 'svelte/store'

export type ThemeFileName = 'dark' | 'light'
export type ThemeName = ThemeFileName | 'auto'
export type ThemeApplier = (name: ThemeFileName) => void | Promise<void>

// Namespaced, like every other key we store (warpgateMenuLocation,
// warpgateWebSSHFontSize, the `warpgate:` prefix in common/autosave.ts).
// HTTP targets are proxied at the portal root, so the portal shares one
// localStorage with every app it proxies, and a bare `theme` collides. Argo CD
// keeps its own `theme` JSON-encoded and JSON.parses it at module scope, so our
// raw 'auto' made JSON.parse throw and its whole bundle died before mounting:
// the proxied UI rendered blank.
const THEME_KEY = 'warpgateTheme'
const savedTheme = (localStorage.getItem(THEME_KEY) ?? 'auto') as ThemeName

function resolveThemeFile(theme: ThemeName): ThemeFileName {
    if (theme === 'auto') {
        return window.matchMedia?.('(prefers-color-scheme: dark)').matches
            ? 'dark'
            : 'light'
    }
    return theme
}

export const currentTheme = writable<ThemeName>(savedTheme)
export const currentThemeFile = writable<ThemeFileName>(
    resolveThemeFile(savedTheme),
)

let applyTheme: ThemeApplier | null = null

export function initTheme(applier: ThemeApplier): void {
    applyTheme = applier
    void loadTheme(get(currentThemeFile))
}

export async function loadTheme(name: ThemeFileName): Promise<void> {
    currentThemeFile.set(name)
    if (applyTheme) {
        await applyTheme(name)
    }
}

window
    .matchMedia('(prefers-color-scheme: dark)')
    .addEventListener('change', event => {
        if (get(currentTheme) === 'auto') {
            void loadTheme(event.matches ? 'dark' : 'light')
        }
    })

export function setCurrentTheme(theme: ThemeName): void {
    localStorage.setItem(THEME_KEY, theme)
    currentTheme.set(theme)
    void loadTheme(resolveThemeFile(theme))
}
