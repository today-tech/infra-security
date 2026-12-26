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

package infra.security.web.session;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.List;

import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.session.SessionInformation;
import infra.security.core.session.SessionRegistry;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.logout.CompositeLogoutHandler;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.authentication.logout.SecurityContextLogoutHandler;
import infra.security.web.util.UrlUtils;
import infra.session.Session;
import infra.util.Assert;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Filter required by concurrent session handling package.
 * <p>
 * This filter performs two functions. First, it calls
 * {@link SessionRegistry#refreshLastRequest(String)}
 * for each request so that registered sessions always have a correct "last update"
 * date/time. Second, it retrieves a
 * {@link SessionInformation} from the
 * <code>SessionRegistry</code> for each request and checks if the session has been marked
 * as expired. If it has been marked as expired, the configured logout handlers will be
 * called (as happens with
 * {@link LogoutFilter}), typically
 * to invalidate the session. To handle the expired session a call to the
 * {@link SessionInformationExpiredStrategy} is made. The session invalidation will cause
 * an {@link HttpSessionDestroyedEvent} to be
 * published via the
 * {@link SessionEventPublisher} registered
 * </p>
 *
 * @author Ben Alex
 * @author Eddú Meléndez
 * @author Marten Deinum
 * @author Onur Kagan Ozcan
 */
public class ConcurrentSessionFilter extends GenericFilterBean {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private final SessionRegistry sessionRegistry;

  private @Nullable String expiredUrl;

  private RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private LogoutHandler handlers = new CompositeLogoutHandler(new SecurityContextLogoutHandler());

  private final SessionInformationExpiredStrategy sessionInformationExpiredStrategy;

  public ConcurrentSessionFilter(SessionRegistry sessionRegistry) {
    Assert.notNull(sessionRegistry, "SessionRegistry required");
    this.sessionRegistry = sessionRegistry;
    this.sessionInformationExpiredStrategy = new ResponseBodySessionInformationExpiredStrategy();
  }

  /**
   * Creates a new instance
   *
   * @param sessionRegistry the SessionRegistry to use
   * @param expiredUrl the URL to redirect to
   * @deprecated use
   * {@link #ConcurrentSessionFilter(SessionRegistry, SessionInformationExpiredStrategy)}
   * with {@link SimpleRedirectSessionInformationExpiredStrategy} instead.
   */
  @Deprecated
  public ConcurrentSessionFilter(SessionRegistry sessionRegistry, String expiredUrl) {
    Assert.notNull(sessionRegistry, "SessionRegistry required");
    Assert.isTrue(UrlUtils.isValidRedirectUrl(expiredUrl), () -> expiredUrl + " isn't a valid redirect URL");
    this.expiredUrl = expiredUrl;
    this.sessionRegistry = sessionRegistry;
    this.sessionInformationExpiredStrategy = (event) -> {
      ServerHttpExchange request = event.getRequest();
      SessionInformation info = event.getSessionInformation();
      this.redirectStrategy.sendRedirect(request, determineExpiredUrl(request, info));
    };
  }

  public ConcurrentSessionFilter(SessionRegistry sessionRegistry,
          SessionInformationExpiredStrategy sessionInformationExpiredStrategy) {
    Assert.notNull(sessionRegistry, "sessionRegistry required");
    Assert.notNull(sessionInformationExpiredStrategy, "sessionInformationExpiredStrategy is required");
    this.sessionRegistry = sessionRegistry;
    this.sessionInformationExpiredStrategy = sessionInformationExpiredStrategy;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.notNull(this.sessionRegistry, "SessionRegistry required");
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    Session session = request.getSession(false);
    if (session != null) {
      SessionInformation info = sessionRegistry.getSessionInformation(session.getId());
      if (info != null) {
        if (info.isExpired()) {
          // Expired - abort processing
          if (logger.isDebugEnabled()) {
            logger.debug("Requested session ID {} has expired.", session);
          }
          doLogout(request);
          sessionInformationExpiredStrategy.onExpiredSessionDetected(new SessionInformationExpiredEvent(info, request, chain));
          return;
        }
        // Non-expired - update last request date/time
        sessionRegistry.refreshLastRequest(info.getSessionId());
      }
    }
    chain.doFilter(request);
  }

  /**
   * Determine the URL for expiration
   *
   * @param request the ServerHttpExchange
   * @param info the {@link SessionInformation}
   * @return the URL for expiration
   * @deprecated Use
   * {@link #ConcurrentSessionFilter(SessionRegistry, SessionInformationExpiredStrategy)}
   * instead.
   */
  @Deprecated
  protected String determineExpiredUrl(ServerHttpExchange request, SessionInformation info) {
    Assert.state(this.expiredUrl != null, "expiredUrl is required");
    return this.expiredUrl;
  }

  private void doLogout(ServerHttpExchange request) {
    Authentication auth = this.securityContextHolderStrategy.getContext().getAuthentication();
    this.handlers.logout(request, auth);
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

  public void setLogoutHandlers(LogoutHandler[] handlers) {
    this.handlers = new CompositeLogoutHandler(handlers);
  }

  /**
   * Set list of {@link LogoutHandler}
   *
   * @param handlers list of {@link LogoutHandler}
   */
  public void setLogoutHandlers(List<LogoutHandler> handlers) {
    this.handlers = new CompositeLogoutHandler(handlers);
  }

  /**
   * Sets the {@link RedirectStrategy} used with
   * {@link #ConcurrentSessionFilter(SessionRegistry, String)}
   *
   * @param redirectStrategy the {@link RedirectStrategy} to use
   * @deprecated use
   * {@link #ConcurrentSessionFilter(SessionRegistry, SessionInformationExpiredStrategy)}
   * instead.
   */
  @Deprecated
  public void setRedirectStrategy(RedirectStrategy redirectStrategy) {
    Assert.notNull(redirectStrategy, "redirectStrategy is required");
    this.redirectStrategy = redirectStrategy;
  }

  /**
   * A {@link SessionInformationExpiredStrategy} that writes an error message to the
   * response body.
   *
   * @author Rob Winch
   */
  private static final class ResponseBodySessionInformationExpiredStrategy
          implements SessionInformationExpiredStrategy {

    @Override
    public void onExpiredSessionDetected(SessionInformationExpiredEvent event) throws IOException {
      var response = event.getRequest();
      response.getWriter().print("This session has been expired (possibly due to multiple concurrent logins being attempted as the same user).");
      response.flush();
    }

  }

}
