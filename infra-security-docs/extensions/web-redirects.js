/* Copyright 2026 - 2027 the TODAY authors. */
'use strict'

const { posix: path } = require('node:path')

// GitHub Pages serves static files. Register aliases before the root component
// extension calculates public paths, including the two renamed integration pages.
function register () {
  const aliases = []
  this.once('contentClassified', ({ contentCatalog }) => {
    for (const page of contentCatalog.findBy({ component: 'security', module: 'ROOT', family: 'page' })) {
      const relative = page.src.relative
      if (!page.out || !/^(migration\/)?web\//.test(relative)) continue
      const oldPath = relative.replace('web/', 'servlet/')
        .replace('/integrations/server-http-exchange.adoc', '/integrations/servlet-api.adoc')
        .replace('/integrations/views.adoc', '/integrations/jsp-taglibs.adoc')
      aliases.push(contentCatalog.registerPageAlias(oldPath, page))
    }
  })
  this.once('redirectsProduced', () => {
    for (const alias of aliases) {
      if (!alias.out) continue
      // Antora's default static redirect omits both the query and the fragment.
      const target = path.relative(path.dirname(alias.out.path), alias.rel.out.path)
      alias.contents = Buffer.from(`<!doctype html>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>Page moved</title>
<script>location.replace(${JSON.stringify(target)} + location.search + (${webFragment})(location.hash))</script>
<noscript><meta http-equiv="refresh" content="0; url=${target}"></noscript>
<a href="${target}">Continue to the new page</a>
`)
    }
  })
}

// This function also runs in the redirect page, without the Antora runtime.
function webFragment (hash) {
  if (hash.startsWith('#servlet-delegatingfilterproxy')) return hash.replace('servlet-delegatingfilterproxy', 'filter-delegation')
  if (hash.startsWith('#servlet-')) return hash.replace('#servlet-', '#web-')
  if (hash.startsWith('#servletapi-')) {
    if (/-(?:async|start-runnable)$/.test(hash)) return '#exchange-async'
    if (/-(?:login|authenticate|change-session-id|31)$/.test(hash)) return '#exchange-login'
    return hash.endsWith('-logout') ? '#exchange-logout' : '#exchange-authentication'
  }
  if (hash.startsWith('#taglibs-csrf')) return '#views-csrf'
  if (['#_declaring_the_taglib', '#_disabling_tag_authorization_for_testing', '#taglibs-authorize', '#_the_accesscontrollist_tag'].includes(hash)) return '#views-authorize'
  if (hash === '#_the_authentication_tag') return '#views-principal'
  const renamed = {
    '#oauth2Client-webclient-servlet': '#oauth2-client-web-client',
    '#match-by-ant': '#match-by-path-pattern',
    '#match-by-dispatcher-type': '#match-by-mvc',
    '#_all_dispatches_are_authorized': '#_request_and_method_authorization',
    '#_automatic_token_inclusion': '#mvc-csrf',
    '#_password_erasure': '#_best_practices',
    '#j2ee-preauth-details': '#_abstractpreauthenticatedprocessingfilter',
    '#_i_am_not_switching_between_http_and_https_but_my_session_is_still_lost_what_happened': '#appendix-faq-https-session',
    '#appendix-faq-web-xml': '#appendix-faq-web-security',
    '#appendix-faq-tomcat-https-session': '#appendix-faq-https-session',
    '#appendix-faq-no-security-on-forward': '#appendix-faq-url-matching',
    '#appendix-faq-method-security-with-taglib': '#appendix-faq-view-authorization'
  }
  return renamed[hash] || hash
}

module.exports = { register, webFragment }
