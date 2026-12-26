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

package infra.security.config.annotation.web.configurers;

import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.config.annotation.web.HttpSecurityBuilder;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Configures non-null URL's to grant access to every URL
 *
 * @author Rob Winch
 */
final class PermitAllSupport {

  private PermitAllSupport() {
  }

  static void permitAll(HttpSecurityBuilder<? extends HttpSecurityBuilder<?>> http, String... urls) {
    for (String url : urls) {
      if (url != null) {
        permitAll(http, new ExactUrlRequestMatcher(url));
      }
    }
  }

  @SuppressWarnings("unchecked")
  static void permitAll(HttpSecurityBuilder<? extends HttpSecurityBuilder<?>> http,
          RequestMatcher... requestMatchers) {
    AuthorizeHttpRequestsConfigurer<?> httpConfigurer = http.getConfigurer(AuthorizeHttpRequestsConfigurer.class);

    Assert.state(httpConfigurer != null,
            "permitAll only works with HttpSecurity.authorizeHttpRequests(). Please define one.");

    for (RequestMatcher matcher : requestMatchers) {
      if (matcher != null) {
        httpConfigurer.addFirst(matcher, SingleResultAuthorizationManager.permitAll());
      }
    }
  }

  private static final class ExactUrlRequestMatcher implements RequestMatcher {

    private final String processUrl;

    private ExactUrlRequestMatcher(String processUrl) {
      this.processUrl = processUrl;
    }

    @Override
    public boolean matches(ServerHttpExchange request) {
      String uri = request.getRequestURI();
      String query = request.getQueryString();
      if (StringUtils.hasText(query)) {
        uri += "?" + query;
      }
      return uri.equals(this.processUrl);
    }

    @Override
    public String toString() {
      return "ExactUrl [processUrl='%s']".formatted(this.processUrl);
    }

  }

}
