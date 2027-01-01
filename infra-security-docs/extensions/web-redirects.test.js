/* Copyright 2026 - 2027 the TODAY authors. */
'use strict'

const { test } = require('node:test')
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const { runInNewContext } = require('node:vm')
const { register } = require('./web-redirects')

test('old web URLs keep the deployment prefix, query string, and section bookmark', () => {
  const pages = ['web/architecture', 'web/integrations/views', 'web/integrations/server-http-exchange',
    'migration/web/oauth2', 'features/index'].map(name => ({ src: { relative: name + '.adoc' }, out: { path: name + '.html' } }))
  const aliases = new Map()
  const contentCatalog = {
    findBy: () => pages,
    registerPageAlias (name, page) {
      const path = name.replace(/\.adoc$/, '.html')
      const alias = { out: { path }, rel: page }
      aliases.set(path, alias)
      return alias
    }
  }
  const generator = new EventEmitter()
  register.call(generator)
  generator.emit('contentClassified', { contentCatalog })
  generator.emit('redirectsProduced')
  assert.equal(aliases.size, 4)

  function follow (from, hash, to) {
    const html = aliases.get(from).contents.toString()
    const location = new URL(`https://example.org/docs/${from}?lang=en${hash}`)
    const fallback = new URL(html.match(/<a href="([^"]+)"/)[1], location)
    location.replace = target => { location.href = new URL(target, location) }
    runInNewContext(html.match(/<script>([\s\S]+)<\/script>/)[1], { location })
    assert.equal(location.href, `https://example.org/docs/${to}`)
    assert.equal(fallback.pathname, location.pathname)
  }
  follow('servlet/architecture.html', '#servlet-filterchainproxy', 'web/architecture.html?lang=en#web-filterchainproxy')
  follow('servlet/architecture.html', '#requestcache', 'web/architecture.html?lang=en#requestcache')
  follow('servlet/integrations/jsp-taglibs.html', '#taglibs-csrfinput', 'web/integrations/views.html?lang=en#views-csrf')
  follow('servlet/integrations/servlet-api.html', '#servletapi-logout', 'web/integrations/server-http-exchange.html?lang=en#exchange-logout')
  follow('migration/servlet/oauth2.html', '', 'migration/web/oauth2.html?lang=en')
})
