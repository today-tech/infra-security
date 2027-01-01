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

package infra.security.web.authentication.logout;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Logs a principal out.
 * <p>
 * Polls a series of {@link LogoutHandler}s. The handlers should be specified in the order
 * they are required. Generally you will want to call logout handlers
 * <code>TokenBasedRememberMeServices</code> and <code>SecurityContextLogoutHandler</code>
 * (in that order).
 * <p>
 * After logout, a redirect will be performed to the URL determined by either the
 * configured <tt>LogoutSuccessHandler</tt> or the <tt>logoutSuccessUrl</tt>, depending on
 * which constructor was used.
 *
 * @author Ben Alex
 * @author Eddú Meléndez
 */
public class LogoutFilter extends GenericFilterBean {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private RequestMatcher logoutRequestMatcher;

  private final LogoutHandler handler;

  private final LogoutSuccessHandler logoutSuccessHandler;

  /**
   * Constructor which takes a <tt>LogoutSuccessHandler</tt> instance to determine the
   * target destination after logging out. The list of <tt>LogoutHandler</tt>s are
   * intended to perform the actual logout functionality (such as clearing the security
   * context, invalidating the session, etc.).
   */
  @SuppressWarnings("NullAway") // Dataflow analysis limitation
  public LogoutFilter(LogoutSuccessHandler logoutSuccessHandler, LogoutHandler... handlers) {
    this.handler = new CompositeLogoutHandler(handlers);
    Assert.notNull(logoutSuccessHandler, "logoutSuccessHandler is required");
    this.logoutSuccessHandler = logoutSuccessHandler;
    setFilterProcessesUrl("/logout");
  }

  @SuppressWarnings("NullAway") // Dataflow analysis limitation
  public LogoutFilter(String logoutSuccessUrl, LogoutHandler... handlers) {
    this.handler = new CompositeLogoutHandler(handlers);
    Assert.isTrue(StringUtils.isEmpty(logoutSuccessUrl) || UrlUtils.isValidRedirectUrl(logoutSuccessUrl),
        () -> logoutSuccessUrl + " isn't a valid redirect URL");
    SimpleUrlLogoutSuccessHandler urlLogoutSuccessHandler = new SimpleUrlLogoutSuccessHandler();
    if (StringUtils.hasText(logoutSuccessUrl)) {
      urlLogoutSuccessHandler.setDefaultTargetUrl(logoutSuccessUrl);
    }
    this.logoutSuccessHandler = urlLogoutSuccessHandler;
    setFilterProcessesUrl("/logout");
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (requiresLogout(request)) {
      Authentication auth = this.securityContextHolderStrategy.getContext().getAuthentication();
      if (this.logger.isDebugEnabled()) {
        this.logger.debug("Logging out [{}]", auth);
      }
      this.handler.logout(request, auth);
      this.logoutSuccessHandler.onLogoutSuccess(request, auth);
      return;
    }
    chain.doFilter(request);
  }

  /**
   * Allow subclasses to modify when a logout should take place.
   *
   * @param request the request
   * @return <code>true</code> if logout should occur, <code>false</code> otherwise
   */
  protected boolean requiresLogout(ServerHttpExchange request) {
    if (this.logoutRequestMatcher.matches(request)) {
      return true;
    }
    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Did not match request to {}", this.logoutRequestMatcher);
    }
    return false;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  public void setLogoutRequestMatcher(RequestMatcher logoutRequestMatcher) {
    Assert.notNull(logoutRequestMatcher, "logoutRequestMatcher is required");
    this.logoutRequestMatcher = logoutRequestMatcher;
  }

  public void setFilterProcessesUrl(String filterProcessesUrl) {
    this.logoutRequestMatcher = pathPattern(filterProcessesUrl).withinApplication();
  }

}
