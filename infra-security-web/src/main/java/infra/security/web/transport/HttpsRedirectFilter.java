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

package infra.security.web.transport;

import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.PortMapper;
import infra.security.web.PortMapperImpl;
import infra.security.web.RedirectStrategy;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Redirects any non-HTTPS request to its HTTPS equivalent.
 *
 * <p>
 * Can be configured to use a {@link RequestMatcher} to narrow which requests get
 * redirected.
 *
 * <p>
 * Can also be configured for custom ports using {@link PortMapper}.
 *
 * @author Josh Cummings
 */
public final class HttpsRedirectFilter extends GenericFilterBean {

  private PortMapper portMapper = new PortMapperImpl();

  private RequestMatcher requestMatcher = AnyRequestMatcher.INSTANCE;

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!isInsecure(request)) {
      chain.doFilter(request);
      return;
    }
    if (!this.requestMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }
    String redirectUri = createRedirectUri(request);
    this.redirectStrategy.sendRedirect(request, redirectUri);
  }

  /**
   * Use this {@link PortMapper} for mapping custom ports
   *
   * @param portMapper the {@link PortMapper} to use
   */
  public void setPortMapper(PortMapper portMapper) {
    Assert.notNull(portMapper, "portMapper is required");
    this.portMapper = portMapper;
  }

  /**
   * Use this {@link RequestMatcher} to narrow which requests are redirected to HTTPS.
   * <p>
   * The filter already first checks for HTTPS in the uri scheme, so it is not necessary
   * to include that check in this matcher.
   *
   * @param requestMatcher the {@link RequestMatcher} to use
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.requestMatcher = requestMatcher;
  }

  private boolean isInsecure(ServerHttpExchange request) {
    return !"https".equals(request.getScheme());
  }

  private String createRedirectUri(ServerHttpExchange request) {
    String url = UrlUtils.buildFullRequestUrl(request);
    UriComponentsBuilder builder = UriComponentsBuilder.forURIString(url);
    UriComponents components = builder.build();
    int port = components.getPort();
    if (port > 0) {
      Integer httpsPort = this.portMapper.lookupHttpsPort(port);
      Assert.state(httpsPort != null, () -> "HTTP Port '" + port + "' does not have a corresponding HTTPS Port");
      builder.port(httpsPort);
    }
    return builder.scheme("https").toUriString();
  }

}
