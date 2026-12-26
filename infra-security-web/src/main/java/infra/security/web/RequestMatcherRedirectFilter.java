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

import infra.util.Assert;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * Filter that redirects requests that match {@link RequestMatcher} to the specified URL.
 *
 * @author Evgeniy Cheban
 */
public final class RequestMatcherRedirectFilter implements Filter {

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private final RequestMatcher requestMatcher;

  private final String redirectUrl;

  /**
   * Create and initialize an instance of the filter.
   *
   * @param requestMatcher the request matcher
   * @param redirectUrl the redirect URL
   */
  public RequestMatcherRedirectFilter(RequestMatcher requestMatcher, String redirectUrl) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    Assert.hasText(redirectUrl, "redirectUrl cannot be empty");
    this.requestMatcher = requestMatcher;
    this.redirectUrl = redirectUrl;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.requestMatcher.matches(request)) {
      this.redirectStrategy.sendRedirect(request, this.redirectUrl);
    }
    else {
      chain.doFilter(request);
    }
  }

}
