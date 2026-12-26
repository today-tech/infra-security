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

import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import infra.security.web.authentication.session.SessionAuthenticationException;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.authentication.session.SessionFixationProtectionStrategy;
import infra.security.web.context.SecurityContextRepository;
import infra.session.Session;
import infra.util.Assert;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Detects that a user has been authenticated since the start of the request and, if they
 * have, calls the configured {@link SessionAuthenticationStrategy} to perform any
 * session-related activity such as activating session-fixation protection mechanisms or
 * checking for multiple concurrent logins.
 *
 * @author Martin Algesten
 * @author Luke Taylor
 */
public class SessionManagementFilter extends GenericFilterBean {

  static final String FILTER_APPLIED = "__infra_security_session_mgmt_filter_applied";

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private final SecurityContextRepository securityContextRepository;

  private final SessionAuthenticationStrategy sessionAuthenticationStrategy;

  private AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

  private @Nullable InvalidSessionStrategy invalidSessionStrategy = null;

  private AuthenticationFailureHandler failureHandler = new SimpleUrlAuthenticationFailureHandler();

  public SessionManagementFilter(SecurityContextRepository securityContextRepository) {
    this(securityContextRepository, new SessionFixationProtectionStrategy());
  }

  public SessionManagementFilter(SecurityContextRepository securityContextRepository, SessionAuthenticationStrategy sessionStrategy) {
    Assert.notNull(securityContextRepository, "SecurityContextRepository is required");
    Assert.notNull(sessionStrategy, "SessionAuthenticationStrategy is required");
    this.securityContextRepository = securityContextRepository;
    this.sessionAuthenticationStrategy = sessionStrategy;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (request.getAttribute(FILTER_APPLIED) != null) {
      chain.doFilter(request);
      return;
    }
    request.setAttribute(FILTER_APPLIED, Boolean.TRUE);
    if (!this.securityContextRepository.containsContext(request)) {
      Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
      if (this.trustResolver.isAuthenticated(authentication)) {
        // The user has been authenticated during the current request, so call the
        // session strategy
        try {
          this.sessionAuthenticationStrategy.onAuthentication(authentication, request);
        }
        catch (SessionAuthenticationException ex) {
          // The session strategy can reject the authentication
          this.logger.debug("SessionAuthenticationStrategy rejected the authentication object", ex);
          this.securityContextHolderStrategy.clearContext();
          this.failureHandler.onAuthenticationFailure(request, ex);
          return;
        }
        // Eagerly save the security context to make it available for any possible
        // re-entrant requests which may occur before the current request
        // completes.
        this.securityContextRepository.saveContext(this.securityContextHolderStrategy.getContext(), request);
      }
      else {
        // No security context or authentication present. Check for a session timeout
        Session session = request.getSession(false);
        if (session != null && session.isExpired()) {
          if (this.logger.isDebugEnabled()) {
            this.logger.debug("Request requested invalid session id {}", request.getSessionId());
          }
          if (this.invalidSessionStrategy != null) {
            this.invalidSessionStrategy.onInvalidSessionDetected(request);
            return;
          }
        }
      }
    }
    chain.doFilter(request);
  }

  /**
   * Sets the strategy which will be invoked instead of allowing the filter chain to
   * proceed, if the user agent requests an invalid session ID. If the property is not
   * set, no action will be taken.
   *
   * @param invalidSessionStrategy the strategy to invoke. Typically a
   * {@link SimpleRedirectInvalidSessionStrategy}.
   */
  public void setInvalidSessionStrategy(InvalidSessionStrategy invalidSessionStrategy) {
    this.invalidSessionStrategy = invalidSessionStrategy;
  }

  /**
   * The handler which will be invoked if the <tt>AuthenticatedSessionStrategy</tt>
   * raises a <tt>SessionAuthenticationException</tt>, indicating that the user is not
   * allowed to be authenticated for this session (typically because they already have
   * too many sessions open).
   *
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler failureHandler) {
    Assert.notNull(failureHandler, "failureHandler is required");
    this.failureHandler = failureHandler;
  }

  /**
   * Sets the {@link AuthenticationTrustResolver} to be used. The default is
   * {@link AuthenticationTrustResolverImpl}.
   *
   * @param trustResolver the {@link AuthenticationTrustResolver} to use. Cannot be
   * null.
   */
  public void setTrustResolver(AuthenticationTrustResolver trustResolver) {
    Assert.notNull(trustResolver, "trustResolver is required");
    this.trustResolver = trustResolver;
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

}
