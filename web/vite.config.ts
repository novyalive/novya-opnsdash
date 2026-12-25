import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// SPA: the Rust binary embeds `build/` and serves `200.html` for every path that is
			// neither a static file nor under `/api`.
			adapter: adapter({ fallback: '200.html' })
		})
	],
	server: {
		// In development, API calls go to the Rust binary.
		proxy: { '/api': 'http://127.0.0.1:8080' }
	}
});
