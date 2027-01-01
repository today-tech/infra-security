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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.authentication.ui;

import java.io.IOException;
import java.util.Collections;
import java.util.Map;
import java.util.function.Function;

import infra.http.HttpMethod;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Generates a default log out page.
 *
 * @author Rob Winch
 */
public class DefaultLogoutPageGeneratingFilter implements Filter {

  private static final Logger logger = LoggerFactory.getLogger(DefaultLogoutPageGeneratingFilter.class);

  private final RequestMatcher matcher = pathPattern(HttpMethod.GET, "/logout").withinApplication();

  private Function<ServerHttpExchange, Map<String, String>> resolveHiddenInputs = (request) -> Collections.emptyMap();

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.matcher.matches(request)) {
      renderLogout(request);
    }
    else {
      if (logger.isTraceEnabled()) {
        logger.trace("Did not render default logout page since request did not match [%s]",
                this.matcher);
      }
      chain.doFilter(request);
    }
  }

  private void renderLogout(ServerHttpExchange request) throws IOException {
    String renderedPage = HtmlTemplates.fromTemplate(LOGOUT_PAGE_TEMPLATE)
            .withValue("contextPath", request.getRequestPath().contextPath().value())
            .withRawHtml("hiddenInputs", renderHiddenInputs(request).indent(8))
            .render();
    request.setContentType("text/html;charset=UTF-8");
    request.getWriter().write(renderedPage);
  }

  /**
   * Sets a Function used to resolve a Map of the hidden inputs where the key is the
   * name of the input and the value is the value of the input. Typically this is used
   * to resolve the CSRF token.
   *
   * @param resolveHiddenInputs the function to resolve the inputs
   */
  public void setResolveHiddenInputs(Function<ServerHttpExchange, Map<String, String>> resolveHiddenInputs) {
    Assert.notNull(resolveHiddenInputs, "resolveHiddenInputs is required");
    this.resolveHiddenInputs = resolveHiddenInputs;
  }

  private String renderHiddenInputs(ServerHttpExchange request) {
    StringBuilder sb = new StringBuilder();
    for (Map.Entry<String, String> input : this.resolveHiddenInputs.apply(request).entrySet()) {
      String inputElement = HtmlTemplates.fromTemplate(HIDDEN_HTML_INPUT_TEMPLATE)
              .withValue("name", input.getKey())
              .withValue("value", input.getValue())
              .render();
      sb.append(inputElement);
    }
    return sb.toString();
  }

  private static final String LOGOUT_PAGE_TEMPLATE = """
          <!DOCTYPE html>
          <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
              <meta name="description" content="">
              <meta name="author" content="">
              <title>Confirm Log Out?</title>
              <link href="{{contextPath}}/default-ui.css" rel="stylesheet" />
            </head>
            <body>
              <div class="content">
                <form class="logout-form" method="post" action="{{contextPath}}/logout">
                  <h2>Are you sure you want to log out?</h2>
          {{hiddenInputs}}
                  <button class="primary" type="submit">Log Out</button>
                </form>
              </div>
            </body>
          </html>""";

  private static final String HIDDEN_HTML_INPUT_TEMPLATE = """
          <input name="{{name}}" type="hidden" value="{{value}}" />
          """;

}
