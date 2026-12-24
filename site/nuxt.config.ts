import fs from 'node:fs'
import path from 'node:path'

// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  modules: [
    '@nuxt/eslint',
    '@nuxt/ui',
    '@nuxt/fonts'
  ],

  devtools: {
    enabled: true
  },

  css: ['~/assets/css/main.css'],

  ui: {
    eslint: {
      rules: {
        'no-unknown-classes': 'error',
        'no-conflicting-classes': 'error',
        'no-palette-colors': 'error'
      }
    }
  },

  routeRules: {
    '/': { prerender: true }
  },

  compatibilityDate: '2026-06-30',

  eslint: {
    config: {
      stylistic: {
        commaDangle: 'never',
        braceStyle: '1tbs'
      }
    }
  },

  fonts: {
    families: [
      { name: 'Sour Gummy', provider: 'google' }
    ]
  },

  vite: {
    plugins: [
      {
        name: 'dev-web-app',
        configureServer(server) {
          const webDir = path.resolve(process.cwd(), '../web')
          server.middlewares.use((req, res, next) => {
            const url = req.url?.split('?')[0]
            if (url === '/app') {
              res.writeHead(302, { Location: '/app/' }).end()
              return
            }
            if (url?.startsWith('/app/')) {
              const file = path.join(webDir, url === '/app/' ? 'index.html' : url.slice(5))
              if (file.startsWith(webDir) && fs.existsSync(file) && fs.statSync(file).isFile()) {
                res.setHeader('Content-Type', Bun.file(file).type)
                fs.createReadStream(file).pipe(res)
                return
              }
            }
            next()
          })
        }
      }
    ]
  }
})
