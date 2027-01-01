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

package infra.security.web.authentication.preauth;

import org.jspecify.annotations.Nullable;

import java.lang.reflect.Method;
import java.util.Set;
import java.util.stream.Collectors;

import infra.context.ApplicationEventPublisher;
import infra.context.ApplicationEventPublisherAware;
import infra.util.Assert;
import infra.lang.Contract;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.WebAttributes;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Base class for processing filters that handle pre-authenticated authentication
 * requests, where it is assumed that the principal has already been authenticated by an
 * external system.
 * <p>
 * The purpose is then only to extract the necessary information on the principal from the
 * incoming request, rather than to authenticate them. External authentication systems may
 * provide this information via request data such as headers or cookies which the
 * pre-authentication system can extract. It is assumed that the external system is
 * responsible for the accuracy of the data and preventing the submission of forged
 * values.
 * <p>
 * Subclasses must implement the {@code getPreAuthenticatedPrincipal()} and
 * {@code getPreAuthenticatedCredentials()} methods. Subclasses of this filter are
 * typically used in combination with a {@code PreAuthenticatedAuthenticationProvider},
 * which is used to load additional data for the user. This provider will reject null
 * credentials, so the {@link #getPreAuthenticatedCredentials} method should not return
 * null for a valid principal.
 * <p>
 * If the security context already contains an {@code Authentication} object (either from
 * a invocation of the filter or because of some other authentication mechanism), the
 * filter will do nothing by default. You can force it to check for a change in the
 * principal by setting the {@link #setCheckForPrincipalChanges(boolean)
 * checkForPrincipalChanges} property.
 * <p>
 * By default, the filter chain will proceed when an authentication attempt fails in order
 * to allow other authentication mechanisms to process the request. To reject the
 * credentials immediately, set the
 * <tt>continueFilterChainOnUnsuccessfulAuthentication</tt> flag to false. The exception
 * raised by the <tt>AuthenticationManager</tt> will the be re-thrown. Note that this will
 * not affect cases where the principal returned by {@link #getPreAuthenticatedPrincipal}
 * is null, when the chain will still proceed as normal.
 * <p>
 * The filter saves the {@link SecurityContext} using the configured
 * {@link SecurityContextRepository}, which can be set via
 * {@link #setSecurityContextRepository}.
 *
 * @author Luke Taylor
 * @author Ruud Senden
 * @author Rob Winch
 * @author Tadaya Tsuyukubo
 */
public abstract class AbstractPreAuthenticatedProcessingFilter extends GenericFilterBean
        implements ApplicationEventPublisherAware {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private @Nullable ApplicationEventPublisher eventPublisher = null;

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  @SuppressWarnings("NullAway.Init")
  private AuthenticationManager authenticationManager;

  private boolean continueFilterChainOnUnsuccessfulAuthentication = true;

  private boolean checkForPrincipalChanges;

  private boolean invalidateSessionOnPrincipalChange = true;

  private @Nullable AuthenticationSuccessHandler authenticationSuccessHandler = null;

  private @Nullable AuthenticationFailureHandler authenticationFailureHandler = null;

  private RequestMatcher requiresAuthenticationRequestMatcher = new PreAuthenticatedProcessingRequestMatcher();

  private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

  private boolean mfaEnabled;

  @Override
  protected void initFilterBean() throws Exception {
    Assert.notNull(this.authenticationManager, "An AuthenticationManager must be set");
  }

  /**
   * Try to authenticate a pre-authenticated user with INFRA Security if the user has
   * not yet been authenticated.
   */
  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.requiresAuthenticationRequestMatcher.matches(request)) {
      if (logger.isDebugEnabled()) {
        logger.debug("Authenticating {}", this.securityContextHolderStrategy.getContext().getAuthentication());
      }
      doAuthenticate((ServerHttpExchange) request);
    }
    else {
      if (logger.isTraceEnabled()) {
        logger.trace("Did not authenticate since request did not match [{}]", this.requiresAuthenticationRequestMatcher);
      }
    }
    chain.doFilter(request);
  }

  /**
   * Determines if the current principal has changed. The default implementation tries
   *
   * <ul>
   * <li>If the {@link #getPreAuthenticatedPrincipal(ServerHttpExchange)} is a String,
   * the {@link Authentication#getName()} is compared against the pre authenticated
   * principal</li>
   * <li>Otherwise, the {@link #getPreAuthenticatedPrincipal(ServerHttpExchange)} is
   * compared against the {@link Authentication#getPrincipal()}
   * </ul>
   *
   * <p>
   * Subclasses can override this method to determine when a principal has changed.
   * </p>
   *
   * @return true if the principal has changed, else false
   */
  protected boolean principalChanged(ServerHttpExchange request, Authentication currentAuthentication) {
    Object principal = getPreAuthenticatedPrincipal(request);
    if ((principal instanceof String) && currentAuthentication.getName().equals(principal)) {
      return false;
    }
    if (principal != null && principal.equals(currentAuthentication.getPrincipal())) {
      return false;
    }
    this.logger.debug("Pre-authenticated principal has changed to {} and will be reauthenticated", principal);
    return true;
  }

  /**
   * Do the actual authentication for a pre-authenticated user.
   */
  private void doAuthenticate(ServerHttpExchange request) throws Exception {
    Object principal = getPreAuthenticatedPrincipal(request);
    if (principal == null) {
      this.logger.debug("No pre-authenticated principal found in request");
      return;
    }
    this.logger.debug("preAuthenticatedPrincipal = {}, trying to authenticate", principal);
    Object credentials = getPreAuthenticatedCredentials(request);
    try {
      PreAuthenticatedAuthenticationToken authenticationRequest = new PreAuthenticatedAuthenticationToken(principal, credentials);
      authenticationRequest.setDetails(this.authenticationDetailsSource.buildDetails(request));
      Authentication authenticationResult = this.authenticationManager.authenticate(authenticationRequest);
      Authentication current = this.securityContextHolderStrategy.getContext().getAuthentication();
      if (shouldPerformMfa(current, authenticationResult)) {
        authenticationResult = authenticationResult.toBuilder()
                .authorities((a) -> {
                  Set<String> newAuthorities = a.stream()
                          .map(GrantedAuthority::getAuthority)
                          .collect(Collectors.toUnmodifiableSet());
                  for (GrantedAuthority currentAuthority : current.getAuthorities()) {
                    if (!newAuthorities.contains(currentAuthority.getAuthority())) {
                      a.add(currentAuthority);
                    }
                  }
                })
                .build();
      }
      successfulAuthentication(request, authenticationResult);
    }
    catch (AuthenticationException ex) {
      unsuccessfulAuthentication(request, ex);
      if (!this.continueFilterChainOnUnsuccessfulAuthentication) {
        throw ex;
      }
    }
  }

  @Contract("null, _ -> false")
  private boolean shouldPerformMfa(@Nullable Authentication current, Authentication authenticationResult) {
    if (!this.mfaEnabled) {
      return false;
    }
    if (current == null || !current.isAuthenticated()) {
      return false;
    }
    if (!declaresToBuilder(authenticationResult)) {
      return false;
    }
    return current.getName().equals(authenticationResult.getName());
  }

  private static boolean declaresToBuilder(Authentication authentication) {
    for (Method method : authentication.getClass().getDeclaredMethods()) {
      if (method.getName().equals("toBuilder") && method.getParameterTypes().length == 0) {
        return true;
      }
    }
    return false;
  }

  /**
   * Puts the <code>Authentication</code> instance returned by the authentication
   * manager into the secure context.
   */
  protected void successfulAuthentication(ServerHttpExchange request, Authentication authResult) throws Exception {
    this.logger.debug("Authentication success: {}", authResult);
    SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
    context.setAuthentication(authResult);
    this.securityContextHolderStrategy.setContext(context);
    this.securityContextRepository.saveContext(context, request);
    if (this.eventPublisher != null) {
      this.eventPublisher.publishEvent(new InteractiveAuthenticationSuccessEvent(authResult, this.getClass()));
    }
    if (this.authenticationSuccessHandler != null) {
      this.authenticationSuccessHandler.onAuthenticationSuccess(request, authResult);
    }
  }

  /**
   * Ensures the authentication object in the secure context is set to null when
   * authentication fails.
   * <p>
   * Caches the failure exception as a request attribute
   */
  protected void unsuccessfulAuthentication(ServerHttpExchange request, AuthenticationException failed) throws Exception {
    this.securityContextHolderStrategy.clearContext();
    this.logger.debug("Cleared security context due to exception", failed);
    request.setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, failed);
    if (this.authenticationFailureHandler != null) {
      this.authenticationFailureHandler.onAuthenticationFailure(request, failed);
    }
  }

  /**
   * @param anApplicationEventPublisher The ApplicationEventPublisher to use
   */
  @Override
  public void setApplicationEventPublisher(ApplicationEventPublisher anApplicationEventPublisher) {
    this.eventPublisher = anApplicationEventPublisher;
  }

  /**
   * Enables Multi-Factor Authentication (MFA) support.
   *
   * @param mfaEnabled true to enable MFA support, false to disable it. Default is
   * false.
   */
  public void setMfaEnabled(boolean mfaEnabled) {
    this.mfaEnabled = mfaEnabled;
  }

  /**
   * Sets the {@link SecurityContextRepository} to save the {@link SecurityContext} on
   * authentication success. The default action is to save the {@link SecurityContext}
   * in {@link Session} using {@link HttpSessionSecurityContextRepository}.
   *
   * @param securityContextRepository the {@link SecurityContextRepository} to use.
   * Cannot be null.
   */
  public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    Assert.notNull(securityContextRepository, "securityContextRepository is required");
    this.securityContextRepository = securityContextRepository;
  }

  /**
   * @param authenticationDetailsSource The AuthenticationDetailsSource to use
   */
  public void setAuthenticationDetailsSource(AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "AuthenticationDetailsSource required");
    this.authenticationDetailsSource = authenticationDetailsSource;
  }

  protected AuthenticationDetailsSource<ServerHttpExchange, ?> getAuthenticationDetailsSource() {
    return this.authenticationDetailsSource;
  }

  /**
   * @param authenticationManager The AuthenticationManager to use
   */
  public void setAuthenticationManager(AuthenticationManager authenticationManager) {
    this.authenticationManager = authenticationManager;
  }

  /**
   * If set to {@code true} (the default), any {@code AuthenticationException} raised by
   * the {@code AuthenticationManager} will be swallowed, and the request will be
   * allowed to proceed, potentially using alternative authentication mechanisms. If
   * {@code false}, authentication failure will result in an immediate exception.
   *
   * @param shouldContinue set to {@code true} to allow the request to proceed after a
   * failed authentication.
   */
  public void setContinueFilterChainOnUnsuccessfulAuthentication(boolean shouldContinue) {
    this.continueFilterChainOnUnsuccessfulAuthentication = shouldContinue;
  }

  /**
   * If set, the pre-authenticated principal will be checked on each request and
   * compared against the name of the current <tt>Authentication</tt> object. A check to
   * determine if {@link Authentication#getPrincipal()} is equal to the principal will
   * also be performed. If a change is detected, the user will be reauthenticated.
   */
  public void setCheckForPrincipalChanges(boolean checkForPrincipalChanges) {
    this.checkForPrincipalChanges = checkForPrincipalChanges;
  }

  /**
   * If <tt>checkForPrincipalChanges</tt> is set, and a change of principal is detected,
   * determines whether any existing session should be invalidated before proceeding to
   * authenticate the new principal.
   *
   * @param invalidateSessionOnPrincipalChange <tt>false</tt> to retain the existing
   * session. Defaults to <tt>true</tt>.
   */
  public void setInvalidateSessionOnPrincipalChange(boolean invalidateSessionOnPrincipalChange) {
    this.invalidateSessionOnPrincipalChange = invalidateSessionOnPrincipalChange;
  }

  /**
   * Sets the strategy used to handle a successful authentication.
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler authenticationSuccessHandler) {
    this.authenticationSuccessHandler = authenticationSuccessHandler;
  }

  /**
   * Sets the strategy used to handle a failed authentication.
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler authenticationFailureHandler) {
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  /**
   * Sets the request matcher to check whether to proceed the request further.
   */
  public void setRequiresAuthenticationRequestMatcher(RequestMatcher requiresAuthenticationRequestMatcher) {
    Assert.notNull(requiresAuthenticationRequestMatcher, "requestMatcher is required");
    this.requiresAuthenticationRequestMatcher = requiresAuthenticationRequestMatcher;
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
   * Override to extract the principal information from the current request
   */
  protected abstract @Nullable Object getPreAuthenticatedPrincipal(ServerHttpExchange request);

  /**
   * Override to extract the credentials (if applicable) from the current request.
   * Should not return null for a valid principal, though some implementations may
   * return a dummy value.
   */
  protected abstract @Nullable Object getPreAuthenticatedCredentials(ServerHttpExchange request);

  /**
   * Request matcher for default auth check logic
   */
  private final class PreAuthenticatedProcessingRequestMatcher implements RequestMatcher {

    @Override
    public boolean matches(ServerHttpExchange request) {
      Authentication currentUser = AbstractPreAuthenticatedProcessingFilter.this.securityContextHolderStrategy
              .getContext()
              .getAuthentication();
      if (currentUser == null) {
        return true;
      }
      if (!AbstractPreAuthenticatedProcessingFilter.this.checkForPrincipalChanges) {
        return false;
      }
      if (!principalChanged(request, currentUser)) {
        return false;
      }
      AbstractPreAuthenticatedProcessingFilter.this.logger
              .debug("Pre-authenticated principal has changed and will be reauthenticated");
      if (AbstractPreAuthenticatedProcessingFilter.this.invalidateSessionOnPrincipalChange) {
        AbstractPreAuthenticatedProcessingFilter.this.securityContextHolderStrategy.clearContext();
        Session session = request.getSession(false);
        if (session != null) {
          AbstractPreAuthenticatedProcessingFilter.this.logger.debug("Invalidating existing session");
          session.invalidate();
          request.getSession();
        }
      }
      return true;
    }

  }

}
