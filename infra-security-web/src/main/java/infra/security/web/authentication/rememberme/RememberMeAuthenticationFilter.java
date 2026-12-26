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

package infra.security.web.authentication.rememberme;

import org.jspecify.annotations.Nullable;

import infra.context.ApplicationEventPublisher;
import infra.context.ApplicationEventPublisherAware;
import infra.util.Assert;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.RememberMeServices;
import infra.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Detects if there is no {@code Authentication} object in the {@code SecurityContext},
 * and populates the context with a remember-me authentication token if a
 * {@link RememberMeServices} implementation so requests.
 * <p>
 * Concrete {@code RememberMeServices} implementations will have their
 * {@link RememberMeServices#autoLogin(ServerHttpExchange)} method
 * called by this filter. If this method returns a non-null {@code Authentication} object,
 * it will be passed to the {@code AuthenticationManager}, so that any
 * authentication-specific behaviour can be achieved. The resulting {@code Authentication}
 * (if successful) will be placed into the {@code SecurityContext}.
 * <p>
 * If authentication is successful, an {@link InteractiveAuthenticationSuccessEvent} will
 * be published to the application context. No events will be published if authentication
 * was unsuccessful, because this would generally be recorded via an
 * {@code AuthenticationManager}-specific application event.
 * <p>
 * Normally the request will be allowed to proceed regardless of whether authentication
 * succeeds or fails. If some control over the destination for authenticated users is
 * required, an {@link AuthenticationSuccessHandler} can be injected
 *
 * @author Ben Alex
 * @author Luke Taylor
 */
public class RememberMeAuthenticationFilter extends GenericFilterBean implements ApplicationEventPublisherAware {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private @Nullable ApplicationEventPublisher eventPublisher;

  private @Nullable AuthenticationSuccessHandler successHandler;

  private final AuthenticationManager authenticationManager;

  private final RememberMeServices rememberMeServices;

  private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

  private SessionAuthenticationStrategy sessionStrategy = new NullAuthenticatedSessionStrategy();

  public RememberMeAuthenticationFilter(AuthenticationManager authenticationManager,
          RememberMeServices rememberMeServices) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.notNull(rememberMeServices, "rememberMeServices is required");
    this.authenticationManager = authenticationManager;
    this.rememberMeServices = rememberMeServices;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.notNull(this.authenticationManager, "authenticationManager must be specified");
    Assert.notNull(this.rememberMeServices, "rememberMeServices must be specified");
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    SecurityContext securityContext = securityContextHolderStrategy.getContext();
    if (securityContext.getAuthentication() != null) {
      if (logger.isDebugEnabled()) {
        logger.debug("SecurityContextHolder not populated with remember-me token, as it already contained: '{}'", securityContext.getAuthentication());
      }
      chain.doFilter(request);
      return;
    }
    Authentication remembermeToken = this.rememberMeServices.autoLogin(request);
    if (remembermeToken != null) {
      // Attempt authentication via AuthenticationManager
      try {
        Authentication rememberMeAuth = this.authenticationManager.authenticate(remembermeToken);
        this.sessionStrategy.onAuthentication(rememberMeAuth, request);
        // Store to SecurityContextHolder
        SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
        context.setAuthentication(rememberMeAuth);
        this.securityContextHolderStrategy.setContext(context);
        onSuccessfulAuthentication(request, rememberMeAuth);
        this.logger.debug("SecurityContextHolder populated with remember-me token: '{}'", rememberMeAuth);
        this.securityContextRepository.saveContext(context, request);
        if (this.eventPublisher != null) {
          this.eventPublisher
                  .publishEvent(new InteractiveAuthenticationSuccessEvent(rememberMeAuth, this.getClass()));
        }
        if (this.successHandler != null) {
          this.successHandler.onAuthenticationSuccess(request, rememberMeAuth);
          return;
        }
      }
      catch (AuthenticationException ex) {
        logger.debug("SecurityContextHolder not populated with remember-me token, as AuthenticationManager "
                + "rejected Authentication returned by RememberMeServices: '{}'; invalidating remember-me token", remembermeToken, ex);
        this.rememberMeServices.loginFail(request);
        onUnsuccessfulAuthentication(request, ex);
      }
    }
    chain.doFilter(request);
  }

  /**
   * Called if a remember-me token is presented and successfully authenticated by the
   * {@code RememberMeServices} {@code autoLogin} method and the
   * {@code AuthenticationManager}.
   */
  protected void onSuccessfulAuthentication(ServerHttpExchange request, Authentication authResult) {
  }

  /**
   * Called if the {@code AuthenticationManager} rejects the authentication object
   * returned from the {@code RememberMeServices} {@code autoLogin} method. This method
   * will not be called when no remember-me token is present in the request and
   * {@code autoLogin} returns {@code null}.
   */
  protected void onUnsuccessfulAuthentication(ServerHttpExchange request, AuthenticationException failed) {
  }

  public RememberMeServices getRememberMeServices() {
    return this.rememberMeServices;
  }

  @Override
  public void setApplicationEventPublisher(ApplicationEventPublisher eventPublisher) {
    this.eventPublisher = eventPublisher;
  }

  /**
   * Allows control over the destination a remembered user is sent to when they are
   * successfully authenticated. By default, the filter will just allow the current
   * request to proceed, but if an {@code AuthenticationSuccessHandler} is set, it will
   * be invoked and the {@code doFilter()} method will return immediately, thus allowing
   * the application to redirect the user to a specific URL, regardless of what the
   * original request was for.
   *
   * @param successHandler the strategy to invoke immediately before returning from
   * {@code doFilter()}.
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler successHandler) {
    Assert.notNull(successHandler, "successHandler is required");
    this.successHandler = successHandler;
  }

  /**
   * Sets the {@link SecurityContextRepository} to save the {@link SecurityContext} on
   * authentication success. The default action is not to save the
   * {@link SecurityContext}.
   *
   * @param securityContextRepository the {@link SecurityContextRepository} to use.
   * Cannot be null.
   */
  public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    Assert.notNull(securityContextRepository, "securityContextRepository is required");
    this.securityContextRepository = securityContextRepository;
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

  /**
   * The session handling strategy which will be invoked immediately after an
   * authentication request is successfully processed by the
   * <tt>AuthenticationManager</tt>. Used, for example, to handle changing of the
   * session identifier to prevent session fixation attacks.
   *
   * @param sessionStrategy the implementation to use. If not set a null implementation
   * is used.
   */
  public void setSessionAuthenticationStrategy(SessionAuthenticationStrategy sessionStrategy) {
    Assert.notNull(sessionStrategy, "sessionStrategy is required");
    this.sessionStrategy = sessionStrategy;
  }

}
