/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map.Entry;

import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.security.crypto.keygen.Base64StringKeyGenerator;
import infra.security.crypto.keygen.StringKeyGenerator;
import infra.web.ServerHttpExchange;
import infra.web.util.HtmlUtils;
import infra.web.util.UriComponentsBuilder;
import infra.web.util.UriUtils;

/**
 * Redirect using an auto-submitting HTML form using the POST method. All query params
 * provided in the URL are changed to inputs in the form so they are submitted as POST
 * data instead of query string data.
 *
 * @author Craig Andrews
 * @author Steve Riesenberg
 */
public final class FormPostRedirectStrategy implements RedirectStrategy {

  private static final String CONTENT_SECURITY_POLICY_HEADER = "Content-Security-Policy";

  private static final String REDIRECT_PAGE_TEMPLATE = """
          <!DOCTYPE html>
          <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
              <meta name="description" content="">
              <meta name="author" content="">
              <title>Redirect</title>
            </head>
            <body>
              <form id="redirect-form" method="POST" action="{{action}}">
                {{params}}
                <noscript>
                  <p>JavaScript is not enabled for this page.</p>
                  <button type="submit">Click to continue</button>
                </noscript>
              </form>
              <script nonce="{{nonce}}">
                document.getElementById("redirect-form").submit();
              </script>
            </body>
          </html>
          """;

  private static final String HIDDEN_INPUT_TEMPLATE = """
          <input name="{{name}}" type="hidden" value="{{value}}" />
          """;

  private static final StringKeyGenerator DEFAULT_NONCE_GENERATOR = new Base64StringKeyGenerator(
          Base64.getUrlEncoder().withoutPadding(), 96);

  @Override
  public void sendRedirect(final ServerHttpExchange request, final String url) throws IOException {
    final UriComponentsBuilder uriComponentsBuilder = UriComponentsBuilder.forURIString(url);

    final StringBuilder hiddenInputsHtmlBuilder = new StringBuilder();
    for (final Entry<String, List<String>> entry : uriComponentsBuilder.build().getQueryParams().entrySet()) {
      final String name = UriUtils.decode(entry.getKey(), StandardCharsets.UTF_8);
      for (final String raw : entry.getValue()) {
        if (raw == null) {
          continue;
        }
        final String value = UriUtils.decode(raw, StandardCharsets.UTF_8);
        final String hiddenInput = HIDDEN_INPUT_TEMPLATE
                .replace("{{name}}", HtmlUtils.htmlEscape(name))
                .replace("{{value}}", HtmlUtils.htmlEscape(value));
        hiddenInputsHtmlBuilder.append(hiddenInput.trim());
      }
    }

    // Create the script-src policy directive for the Content-Security-Policy header
    final String nonce = DEFAULT_NONCE_GENERATOR.generateKey();
    final String policyDirective = "script-src 'nonce-%s'".formatted(nonce);

    final String html = REDIRECT_PAGE_TEMPLATE
            // Clear the query string as we don't want that to be part of the form action URL
            .replace("{{action}}", HtmlUtils.htmlEscape(uriComponentsBuilder.replaceQuery(null).build().toUriString()))
            .replace("{{params}}", hiddenInputsHtmlBuilder.toString())
            .replace("{{nonce}}", HtmlUtils.htmlEscape(nonce));

    request.setStatus(HttpStatus.OK);
    request.setContentType(MediaType.TEXT_HTML_VALUE);
    request.setHeader(CONTENT_SECURITY_POLICY_HEADER, policyDirective);
    request.getWriter().write(html);
    request.flush();
  }

}
