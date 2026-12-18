import { mount } from 'svelte'
import '../theme/gateway'
import Root from './Root.svelte'

mount(Root, {
    // biome-ignore lint/style/noNonNullAssertion: x
    target: document.getElementById('app')!,
})
