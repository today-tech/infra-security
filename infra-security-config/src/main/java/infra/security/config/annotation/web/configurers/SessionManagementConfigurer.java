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

package infra.security.config.annotation.web.configurers;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import infra.context.ApplicationContext;
import infra.context.ApplicationListener;
import infra.context.event.GenericApplicationListenerAdapter;
import infra.context.event.SmartApplicationListener;
import infra.util.Assert;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.HttpSecurityBuilder;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.http.SessionCreationPolicy;
import infra.security.context.DelegatingApplicationListener;
import infra.security.core.session.SessionRegistry;
import infra.security.core.session.SessionRegistryImpl;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import infra.security.web.authentication.session.CompositeSessionAuthenticationStrategy;
import infra.security.web.authentication.session.ConcurrentSessionControlAuthenticationStrategy;
import infra.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import infra.security.web.authentication.session.RegisterSessionAuthenticationStrategy;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.authentication.session.SessionFixationProtectionStrategy;
import infra.security.web.authentication.session.SessionLimit;
import infra.security.web.context.DelegatingSecurityContextRepository;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.NullSecurityContextRepository;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.savedrequest.NullRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.session.ConcurrentSessionFilter;
import infra.security.web.session.ForceEagerSessionCreationFilter;
import infra.security.web.session.InvalidSessionStrategy;
import infra.security.web.session.SessionInformationExpiredStrategy;
import infra.security.web.session.SessionManagementFilter;
import infra.security.web.session.SimpleRedirectInvalidSessionStrategy;
import infra.security.web.session.SimpleRedirectSessionInformationExpiredStrategy;
import infra.session.Session;
import infra.util.CollectionUtils;

/**
 * Allows configuring session management.
 *
 * <h2>Security Filters</h2>
 *
 * The following Filters are populated
 *
 * <ul>
 * <li>{@link SessionManagementFilter}</li>
 * <li>{@link ConcurrentSessionFilter} if there are restrictions on how many concurrent
 * sessions a user can have</li>
 * </ul>
 *
 * <h2>Shared Objects Created</h2>
 *
 * The following shared objects are created:
 *
 * <ul>
 * <li>{@link RequestCache}</li>
 * <li>{@link SecurityContextRepository}</li>
 * <li>{@link SessionManagementConfigurer}</li>
 * <li>{@link InvalidSessionStrategy}</li>
 * </ul>
 *
 * <h2>Shared Objects Used</h2>
 *
 * <ul>
 * <li>{@link SecurityContextRepository}</li>
 * <li>{@link AuthenticationTrustResolver} is optionally used to populate the
 * {@link HttpSessionSecurityContextRepository} and {@link SessionManagementFilter}</li>
 * </ul>
 *
 * @author Rob Winch
 * @author Onur Kagan Ozcan
 * @author Ngoc Nhan
 * @see SessionManagementFilter
 * @see ConcurrentSessionFilter
 */
public final class SessionManagementConfigurer<H extends HttpSecurityBuilder<H>>
        extends AbstractHttpConfigurer<SessionManagementConfigurer<H>, H> {

  private final SessionAuthenticationStrategy DEFAULT_SESSION_FIXATION_STRATEGY = createDefaultSessionFixationProtectionStrategy();

  private SessionAuthenticationStrategy sessionFixationAuthenticationStrategy = this.DEFAULT_SESSION_FIXATION_STRATEGY;

  private SessionAuthenticationStrategy sessionAuthenticationStrategy;

  private SessionAuthenticationStrategy providedSessionAuthenticationStrategy;

  private InvalidSessionStrategy invalidSessionStrategy;

  private SessionInformationExpiredStrategy expiredSessionStrategy;

  private List<SessionAuthenticationStrategy> sessionAuthenticationStrategies = new ArrayList<>();

  private SessionRegistry sessionRegistry;

  private SessionLimit sessionLimit;

  private String expiredUrl;

  private boolean maxSessionsPreventsLogin;

  private SessionCreationPolicy sessionPolicy;

  private String invalidSessionUrl;

  private String sessionAuthenticationErrorUrl;

  private AuthenticationFailureHandler sessionAuthenticationFailureHandler;

  private Set<String> propertiesThatRequireImplicitAuthentication = new HashSet<>();

  private Boolean requireExplicitAuthenticationStrategy;

  /**
   * This should not use RequestAttributeSecurityContextRepository since that is
   * stateless and session management is about state management.
   */
  private SecurityContextRepository sessionManagementSecurityContextRepository = new HttpSessionSecurityContextRepository();

  /**
   * Creates a new instance
   *
   * @see HttpSecurity#sessionManagement(Customizer)
   */
  public SessionManagementConfigurer() {
  }

  /**
   * Setting this attribute will inject the {@link SessionManagementFilter} with a
   * {@link SimpleRedirectInvalidSessionStrategy} configured with the attribute value.
   * When an invalid session ID is submitted, the strategy will be invoked, redirecting
   * to the configured URL.
   *
   * @param invalidSessionUrl the URL to redirect to when an invalid session is detected
   * @return the {@link SessionManagementConfigurer} for further customization
   */
  public SessionManagementConfigurer<H> invalidSessionUrl(String invalidSessionUrl) {
    this.invalidSessionUrl = invalidSessionUrl;
    this.propertiesThatRequireImplicitAuthentication.add("invalidSessionUrl = " + invalidSessionUrl);
    return this;
  }

  /**
   * Setting this means that explicit invocation of
   * {@link SessionAuthenticationStrategy} is required.
   *
   * @param requireExplicitAuthenticationStrategy require explicit invocation of
   * {@link SessionAuthenticationStrategy}
   * @return the {@link SessionManagementConfigurer} for further customization
   */
  public SessionManagementConfigurer<H> requireExplicitAuthenticationStrategy(
          boolean requireExplicitAuthenticationStrategy) {
    this.requireExplicitAuthenticationStrategy = requireExplicitAuthenticationStrategy;
    return this;
  }

  /**
   * Setting this attribute will inject the provided invalidSessionStrategy into the
   * {@link SessionManagementFilter}. When an invalid session ID is submitted, the
   * strategy will be invoked, redirecting to the configured URL.
   *
   * @param invalidSessionStrategy the strategy to use when an invalid session ID is
   * submitted.
   * @return the {@link SessionManagementConfigurer} for further customization
   */
  public SessionManagementConfigurer<H> invalidSessionStrategy(InvalidSessionStrategy invalidSessionStrategy) {
    Assert.notNull(invalidSessionStrategy, "invalidSessionStrategy");
    this.invalidSessionStrategy = invalidSessionStrategy;
    this.propertiesThatRequireImplicitAuthentication.add("invalidSessionStrategy = " + invalidSessionStrategy);
    return this;
  }

  /**
   * Defines the URL of the error page which should be shown when the
   * SessionAuthenticationStrategy raises an exception. If not set, an unauthorized
   * (402) error code will be returned to the client. Note that this attribute doesn't
   * apply if the error occurs during a form-based login, where the URL for
   * authentication failure will take precedence.
   *
   * @param sessionAuthenticationErrorUrl the URL to redirect to
   * @return the {@link SessionManagementConfigurer} for further customization
   */
  public SessionManagementConfigurer<H> sessionAuthenticationErrorUrl(String sessionAuthenticationErrorUrl) {
    this.sessionAuthenticationErrorUrl = sessionAuthenticationErrorUrl;
    this.propertiesThatRequireImplicitAuthentication
            .add("sessionAuthenticationErrorUrl = " + sessionAuthenticationErrorUrl);
    return this;
  }

  /**
   * Defines the {@code AuthenticationFailureHandler} which will be used when the
   * SessionAuthenticationStrategy raises an exception. If not set, an unauthorized
   * (402) error code will be returned to the client. Note that this attribute doesn't
   * apply if the error occurs during a form-based login, where the URL for
   * authentication failure will take precedence.
   *
   * @param sessionAuthenticationFailureHandler the handler to use
   * @return the {@link SessionManagementConfigurer} for further customization
   */
  public SessionManagementConfigurer<H> sessionAuthenticationFailureHandler(AuthenticationFailureHandler sessionAuthenticationFailureHandler) {
    this.sessionAuthenticationFailureHandler = sessionAuthenticationFailureHandler;
    this.propertiesThatRequireImplicitAuthentication
            .add("sessionAuthenticationFailureHandler = " + sessionAuthenticationFailureHandler);
    return this;
  }

  /**
   * Allows specifying the {@link SessionCreationPolicy}
   *
   * @param sessionCreationPolicy the {@link SessionCreationPolicy} to use. Cannot be
   * null.
   * @return the {@link SessionManagementConfigurer} for further customizations
   * @throws IllegalArgumentException if {@link SessionCreationPolicy} is null.
   * @see SessionCreationPolicy
   */
  public SessionManagementConfigurer<H> sessionCreationPolicy(SessionCreationPolicy sessionCreationPolicy) {
    Assert.notNull(sessionCreationPolicy, "sessionCreationPolicy is required");
    this.sessionPolicy = sessionCreationPolicy;
    this.propertiesThatRequireImplicitAuthentication.add("sessionCreationPolicy = " + sessionCreationPolicy);
    return this;
  }

  /**
   * Allows explicitly specifying the {@link SessionAuthenticationStrategy}. The default
   * is to use {@link ChangeSessionIdAuthenticationStrategy}. If restricting the maximum
   * number of sessions is configured, then
   * {@link CompositeSessionAuthenticationStrategy} delegating to
   * {@link ConcurrentSessionControlAuthenticationStrategy}, the default OR supplied
   * {@code SessionAuthenticationStrategy} and
   * {@link RegisterSessionAuthenticationStrategy}.
   *
   * <p>
   * NOTE: Supplying a custom {@link SessionAuthenticationStrategy} will override the
   * default session fixation strategy.
   *
   * @return the {@link SessionManagementConfigurer} for further customizations
   */
  public SessionManagementConfigurer<H> sessionAuthenticationStrategy(
          SessionAuthenticationStrategy sessionAuthenticationStrategy) {
    this.providedSessionAuthenticationStrategy = sessionAuthenticationStrategy;
    this.propertiesThatRequireImplicitAuthentication
            .add("sessionAuthenticationStrategy = " + sessionAuthenticationStrategy);
    return this;
  }

  /**
   * Adds an additional {@link SessionAuthenticationStrategy} to be used within the
   * {@link CompositeSessionAuthenticationStrategy}.
   *
   * @return the {@link SessionManagementConfigurer} for further customizations
   */
  public SessionManagementConfigurer<H> addSessionAuthenticationStrategy(SessionAuthenticationStrategy sessionAuthenticationStrategy) {
    this.sessionAuthenticationStrategies.add(sessionAuthenticationStrategy);
    return this;
  }

  /**
   * Allows changing the default {@link SessionFixationProtectionStrategy}.
   *
   * @return the {@link SessionFixationConfigurer} for further customizations
   */
  public SessionFixationConfigurer sessionFixation() {
    return new SessionFixationConfigurer();
  }

  /**
   * Allows configuring session fixation protection.
   *
   * @param sessionFixationCustomizer the {@link Customizer} to provide more options for
   * the {@link SessionFixationConfigurer}
   * @return the {@link SessionManagementConfigurer} for further customizations
   */
  public SessionManagementConfigurer<H> sessionFixation(Customizer<SessionFixationConfigurer> sessionFixationCustomizer) {
    sessionFixationCustomizer.customize(new SessionFixationConfigurer());
    return this;
  }

  /**
   * Controls the maximum number of sessions for a user. The default is to allow any
   * number of sessions.
   *
   * @param maximumSessions the maximum number of sessions for a user
   * @return the {@link SessionManagementConfigurer} for further customizations
   */
  public ConcurrencyControlConfigurer maximumSessions(int maximumSessions) {
    this.sessionLimit = SessionLimit.of(maximumSessions);
    this.propertiesThatRequireImplicitAuthentication.add("maximumSessions = " + maximumSessions);
    return new ConcurrencyControlConfigurer();
  }

  /**
   * Controls the maximum number of sessions for a user. The default is to allow any
   * number of users.
   *
   * @param sessionConcurrencyCustomizer the {@link Customizer} to provide more options
   * for the {@link ConcurrencyControlConfigurer}
   * @return the {@link SessionManagementConfigurer} for further customizations
   */
  public SessionManagementConfigurer<H> sessionConcurrency(Customizer<ConcurrencyControlConfigurer> sessionConcurrencyCustomizer) {
    sessionConcurrencyCustomizer.customize(new ConcurrencyControlConfigurer());
    return this;
  }

  /**
   * Invokes {@link #postProcess(Object)} and sets the
   * {@link SessionAuthenticationStrategy} for session fixation.
   */
  private void setSessionFixationAuthenticationStrategy(SessionAuthenticationStrategy sessionFixationAuthenticationStrategy) {
    this.sessionFixationAuthenticationStrategy = postProcess(sessionFixationAuthenticationStrategy);
  }

  @Override
  public void init(H http) {
    SecurityContextRepository securityContextRepository = http.getSharedObject(SecurityContextRepository.class);
    boolean stateless = isStateless();
    if (securityContextRepository == null) {
      if (stateless) {
        http.setSharedObject(SecurityContextRepository.class, new RequestAttributeSecurityContextRepository());
        this.sessionManagementSecurityContextRepository = new NullSecurityContextRepository();
      }
      else {
        HttpSessionSecurityContextRepository httpSecurityRepository = new HttpSessionSecurityContextRepository();
        httpSecurityRepository.setAllowSessionCreation(isAllowSessionCreation());
        AuthenticationTrustResolver trustResolver = http.getSharedObject(AuthenticationTrustResolver.class);
        if (trustResolver != null) {
          httpSecurityRepository.setTrustResolver(trustResolver);
        }
        this.sessionManagementSecurityContextRepository = httpSecurityRepository;
        DelegatingSecurityContextRepository defaultRepository = new DelegatingSecurityContextRepository(
                httpSecurityRepository, new RequestAttributeSecurityContextRepository());
        http.setSharedObject(SecurityContextRepository.class, defaultRepository);
      }
    }
    else {
      this.sessionManagementSecurityContextRepository = securityContextRepository;
    }
    RequestCache requestCache = http.getSharedObject(RequestCache.class);
    if (requestCache == null) {
      if (stateless) {
        http.setSharedObject(RequestCache.class, new NullRequestCache());
      }
    }
    http.setSharedObject(SessionAuthenticationStrategy.class, getSessionAuthenticationStrategy(http));
    http.setSharedObject(InvalidSessionStrategy.class, getInvalidSessionStrategy());
  }

  @Override
  public void configure(H http) {
    SessionManagementFilter sessionManagementFilter = createSessionManagementFilter(http);
    if (sessionManagementFilter != null) {
      http.addFilter(sessionManagementFilter);
    }
    if (isConcurrentSessionControlEnabled()) {
      ConcurrentSessionFilter concurrentSessionFilter = createConcurrencyFilter(http);

      concurrentSessionFilter = postProcess(concurrentSessionFilter);
      http.addFilter(concurrentSessionFilter);
    }
    if (this.sessionPolicy == SessionCreationPolicy.ALWAYS) {
      http.addFilter(new ForceEagerSessionCreationFilter());
    }
  }

  private boolean shouldRequireExplicitAuthenticationStrategy() {
    boolean defaultRequireExplicitAuthenticationStrategy = this.propertiesThatRequireImplicitAuthentication
            .isEmpty();
    if (this.requireExplicitAuthenticationStrategy == null) {
      // explicit is not set, use default
      return defaultRequireExplicitAuthenticationStrategy;
    }
    if (this.requireExplicitAuthenticationStrategy && !defaultRequireExplicitAuthenticationStrategy) {
      // explicit disabled and implicit requires it
      throw new IllegalStateException(
              "Invalid configuration that explicitly sets requireExplicitAuthenticationStrategy to "
                      + this.requireExplicitAuthenticationStrategy
                      + " but implicitly requires it due to the following properties being set: "
                      + this.propertiesThatRequireImplicitAuthentication);
    }
    return this.requireExplicitAuthenticationStrategy;
  }

  private SessionManagementFilter createSessionManagementFilter(H http) {
    if (shouldRequireExplicitAuthenticationStrategy()) {
      return null;
    }
    SecurityContextRepository securityContextRepository = this.sessionManagementSecurityContextRepository;
    SessionManagementFilter sessionManagementFilter = new SessionManagementFilter(securityContextRepository,
            getSessionAuthenticationStrategy(http));
    if (this.sessionAuthenticationErrorUrl != null) {
      sessionManagementFilter.setAuthenticationFailureHandler(
              new SimpleUrlAuthenticationFailureHandler(this.sessionAuthenticationErrorUrl));
    }
    InvalidSessionStrategy strategy = getInvalidSessionStrategy();
    if (strategy != null) {
      sessionManagementFilter.setInvalidSessionStrategy(strategy);
    }
    AuthenticationFailureHandler failureHandler = getSessionAuthenticationFailureHandler();
    if (failureHandler != null) {
      sessionManagementFilter.setAuthenticationFailureHandler(failureHandler);
    }
    AuthenticationTrustResolver trustResolver = http.getSharedObject(AuthenticationTrustResolver.class);
    if (trustResolver != null) {
      sessionManagementFilter.setTrustResolver(trustResolver);
    }
    sessionManagementFilter.setSecurityContextHolderStrategy(getSecurityContextHolderStrategy());
    return postProcess(sessionManagementFilter);
  }

  private ConcurrentSessionFilter createConcurrencyFilter(H http) {
    SessionInformationExpiredStrategy expireStrategy = getExpiredSessionStrategy();
    SessionRegistry sessionRegistry = getSessionRegistry(http);
    ConcurrentSessionFilter concurrentSessionFilter = (expireStrategy != null)
            ? new ConcurrentSessionFilter(sessionRegistry, expireStrategy)
            : new ConcurrentSessionFilter(sessionRegistry);
    LogoutConfigurer<H> logoutConfigurer = http.getConfigurer(LogoutConfigurer.class);
    if (logoutConfigurer != null) {
      List<LogoutHandler> logoutHandlers = logoutConfigurer.getLogoutHandlers();
      if (CollectionUtils.isNotEmpty(logoutHandlers)) {
        concurrentSessionFilter.setLogoutHandlers(logoutHandlers);
      }
    }
    concurrentSessionFilter.setSecurityContextHolderStrategy(getSecurityContextHolderStrategy());
    return concurrentSessionFilter;
  }

  /**
   * Gets the {@link InvalidSessionStrategy} to use. If null and
   * {@link #invalidSessionUrl} is not null defaults to
   * {@link SimpleRedirectInvalidSessionStrategy}.
   *
   * @return the {@link InvalidSessionStrategy} to use
   */
  InvalidSessionStrategy getInvalidSessionStrategy() {
    if (this.invalidSessionStrategy != null) {
      return this.invalidSessionStrategy;
    }
    if (this.invalidSessionUrl == null) {
      return null;
    }
    this.invalidSessionStrategy = new SimpleRedirectInvalidSessionStrategy(this.invalidSessionUrl);
    return this.invalidSessionStrategy;
  }

  SessionInformationExpiredStrategy getExpiredSessionStrategy() {
    if (this.expiredSessionStrategy != null) {
      return this.expiredSessionStrategy;
    }
    if (this.expiredUrl == null) {
      return null;
    }
    this.expiredSessionStrategy = new SimpleRedirectSessionInformationExpiredStrategy(this.expiredUrl);
    return this.expiredSessionStrategy;
  }

  AuthenticationFailureHandler getSessionAuthenticationFailureHandler() {
    if (this.sessionAuthenticationFailureHandler != null) {
      return this.sessionAuthenticationFailureHandler;
    }
    if (this.sessionAuthenticationErrorUrl == null) {
      return null;
    }
    this.sessionAuthenticationFailureHandler = new SimpleUrlAuthenticationFailureHandler(
            this.sessionAuthenticationErrorUrl);
    return this.sessionAuthenticationFailureHandler;
  }

  /**
   * Gets the {@link SessionCreationPolicy}. Can not be null.
   *
   * @return the {@link SessionCreationPolicy}
   */
  SessionCreationPolicy getSessionCreationPolicy() {
    if (this.sessionPolicy != null) {
      return this.sessionPolicy;
    }
    SessionCreationPolicy sessionPolicy = getBuilder().getSharedObject(SessionCreationPolicy.class);
    return (sessionPolicy != null) ? sessionPolicy : SessionCreationPolicy.IF_REQUIRED;
  }

  /**
   * Returns true if the {@link SessionCreationPolicy} allows session creation, else
   * false
   *
   * @return true if the {@link SessionCreationPolicy} allows session creation
   */
  private boolean isAllowSessionCreation() {
    SessionCreationPolicy sessionPolicy = getSessionCreationPolicy();
    return SessionCreationPolicy.ALWAYS == sessionPolicy || SessionCreationPolicy.IF_REQUIRED == sessionPolicy;
  }

  /**
   * Returns true if the {@link SessionCreationPolicy} is stateless
   *
   * @return whether the session creation policy is stateless
   */
  private boolean isStateless() {
    SessionCreationPolicy sessionPolicy = getSessionCreationPolicy();
    return SessionCreationPolicy.STATELESS == sessionPolicy;
  }

  /**
   * Gets the customized {@link SessionAuthenticationStrategy} if
   * {@link #sessionAuthenticationStrategy(SessionAuthenticationStrategy)} was
   * specified. Otherwise creates a default {@link SessionAuthenticationStrategy}.
   *
   * @return the {@link SessionAuthenticationStrategy} to use
   */
  private SessionAuthenticationStrategy getSessionAuthenticationStrategy(H http) {
    if (this.sessionAuthenticationStrategy != null) {
      return this.sessionAuthenticationStrategy;
    }
    List<SessionAuthenticationStrategy> delegateStrategies = this.sessionAuthenticationStrategies;
    SessionAuthenticationStrategy defaultSessionAuthenticationStrategy;
    if (this.providedSessionAuthenticationStrategy == null) {
      // If the user did not provide a SessionAuthenticationStrategy
      // then default to sessionFixationAuthenticationStrategy
      defaultSessionAuthenticationStrategy = postProcess(this.sessionFixationAuthenticationStrategy);
    }
    else {
      defaultSessionAuthenticationStrategy = this.providedSessionAuthenticationStrategy;
    }
    if (isConcurrentSessionControlEnabled()) {
      SessionRegistry sessionRegistry = getSessionRegistry(http);
      ConcurrentSessionControlAuthenticationStrategy concurrentSessionControlStrategy = new ConcurrentSessionControlAuthenticationStrategy(
              sessionRegistry);
      concurrentSessionControlStrategy.setMaximumSessions(this.sessionLimit);
      concurrentSessionControlStrategy.setExceptionIfMaximumExceeded(this.maxSessionsPreventsLogin);
      concurrentSessionControlStrategy = postProcess(concurrentSessionControlStrategy);
      RegisterSessionAuthenticationStrategy registerSessionStrategy = new RegisterSessionAuthenticationStrategy(
              sessionRegistry);
      registerSessionStrategy = postProcess(registerSessionStrategy);

      delegateStrategies.addAll(Arrays.asList(concurrentSessionControlStrategy,
              defaultSessionAuthenticationStrategy, registerSessionStrategy));
    }
    else {
      delegateStrategies.add(defaultSessionAuthenticationStrategy);
    }
    this.sessionAuthenticationStrategy = postProcess(
            new CompositeSessionAuthenticationStrategy(delegateStrategies));
    return this.sessionAuthenticationStrategy;
  }

  private SessionRegistry getSessionRegistry(H http) {
    if (this.sessionRegistry == null) {
      this.sessionRegistry = getBeanOrNull(SessionRegistry.class);
    }
    if (this.sessionRegistry == null) {
      SessionRegistryImpl sessionRegistry = new SessionRegistryImpl();
      registerDelegateApplicationListener(http, sessionRegistry);
      this.sessionRegistry = sessionRegistry;
    }
    return this.sessionRegistry;
  }

  private void registerDelegateApplicationListener(H http, ApplicationListener<?> delegate) {
    DelegatingApplicationListener delegating = getBeanOrNull(DelegatingApplicationListener.class);
    if (delegating == null) {
      return;
    }
    SmartApplicationListener smartListener = new GenericApplicationListenerAdapter(delegate);
    delegating.addListener(smartListener);
  }

  /**
   * Returns true if the number of concurrent sessions per user should be restricted.
   *
   * @return whether concurrent sessions are limited
   */
  private boolean isConcurrentSessionControlEnabled() {
    return this.sessionLimit != null;
  }

  /**
   * Creates the default {@link SessionAuthenticationStrategy} for session fixation
   *
   * @return the default {@link SessionAuthenticationStrategy} for session fixation
   */
  private static SessionAuthenticationStrategy createDefaultSessionFixationProtectionStrategy() {
    return new ChangeSessionIdAuthenticationStrategy();
  }

  private <T> T getBeanOrNull(Class<T> type) {
    ApplicationContext context = getBuilder().getSharedObject(ApplicationContext.class);
    if (context == null) {
      return null;
    }

    return context.getBeanProvider(type).getIfUnique();
  }

  /**
   * Allows configuring SessionFixation protection
   *
   * @author Rob Winch
   */
  public final class SessionFixationConfigurer {

    /**
     * Specifies that a new session should be created, but the session attributes from
     * the original {@link Session} should not be retained.
     *
     * @return the {@link SessionManagementConfigurer} for further customizations
     */
    public SessionManagementConfigurer<H> newSession() {
      SessionFixationProtectionStrategy sessionFixationProtectionStrategy = new SessionFixationProtectionStrategy();
      sessionFixationProtectionStrategy.setMigrateSessionAttributes(false);
      setSessionFixationAuthenticationStrategy(sessionFixationProtectionStrategy);
      return SessionManagementConfigurer.this;
    }

    /**
     * Specifies that a new session should be created and the session attributes from
     * the original {@link Session} should be retained.
     *
     * @return the {@link SessionManagementConfigurer} for further customizations
     */
    public SessionManagementConfigurer<H> migrateSession() {
      setSessionFixationAuthenticationStrategy(new SessionFixationProtectionStrategy());
      return SessionManagementConfigurer.this;
    }

    /**
     * Calls {@link infra.web.ServerHttpExchange#changeSessionId()} on authentication
     * to change the session ID and retain all session attributes.
     *
     * @return the {@link SessionManagementConfigurer} for further customizations
     */
    public SessionManagementConfigurer<H> changeSessionId() {
      setSessionFixationAuthenticationStrategy(new ChangeSessionIdAuthenticationStrategy());
      return SessionManagementConfigurer.this;
    }

    /**
     * Specifies that no session fixation protection should be enabled. This may be
     * useful when utilizing other mechanisms for protecting against session fixation.
     * For example, if application container session fixation protection is already in
     * use. Otherwise, this option is not recommended.
     *
     * @return the {@link SessionManagementConfigurer} for further customizations
     */
    public SessionManagementConfigurer<H> none() {
      setSessionFixationAuthenticationStrategy(new NullAuthenticatedSessionStrategy());
      return SessionManagementConfigurer.this;
    }

  }

  /**
   * Allows configuring controlling of multiple sessions.
   *
   * @author Rob Winch
   */
  public final class ConcurrencyControlConfigurer {

    private ConcurrencyControlConfigurer() {
    }

    /**
     * Controls the maximum number of sessions for a user. The default is to allow any
     * number of users.
     *
     * @param maximumSessions the maximum number of sessions for a user
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer maximumSessions(int maximumSessions) {
      SessionManagementConfigurer.this.sessionLimit = SessionLimit.of(maximumSessions);
      return this;
    }

    /**
     * Determines the behaviour when a session limit is detected.
     *
     * @param sessionLimit the {@link SessionLimit} to check the maximum number of
     * sessions for a user
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer maximumSessions(SessionLimit sessionLimit) {
      SessionManagementConfigurer.this.sessionLimit = sessionLimit;
      return this;
    }

    /**
     * The URL to redirect to if a user tries to access a resource and their session
     * has been expired due to too many sessions for the current user. The default is
     * to write a simple error message to the response.
     *
     * @param expiredUrl the URL to redirect to
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer expiredUrl(String expiredUrl) {
      SessionManagementConfigurer.this.expiredUrl = expiredUrl;
      return this;
    }

    /**
     * Determines the behaviour when an expired session is detected.
     *
     * @param expiredSessionStrategy the {@link SessionInformationExpiredStrategy} to
     * use when an expired session is detected.
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer expiredSessionStrategy(
            SessionInformationExpiredStrategy expiredSessionStrategy) {
      SessionManagementConfigurer.this.expiredSessionStrategy = expiredSessionStrategy;
      return this;
    }

    /**
     * If true, prevents a user from authenticating when the
     * {@link #maximumSessions(int)} has been reached. Otherwise (default), the user
     * who authenticates is allowed access and an existing user's session is expired.
     * The user's who's session is forcibly expired is sent to
     * {@link #expiredUrl(String)}. The advantage of this approach is if a user
     * accidentally does not log out, there is no need for an administrator to
     * intervene or wait till their session expires.
     *
     * @param maxSessionsPreventsLogin true to have an error at time of
     * authentication, else false (default)
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer maxSessionsPreventsLogin(boolean maxSessionsPreventsLogin) {
      SessionManagementConfigurer.this.maxSessionsPreventsLogin = maxSessionsPreventsLogin;
      return this;
    }

    /**
     * Controls the {@link SessionRegistry} implementation used. The default is
     * {@link SessionRegistryImpl} which is an in memory implementation.
     *
     * @param sessionRegistry the {@link SessionRegistry} to use
     * @return the {@link ConcurrencyControlConfigurer} for further customizations
     */
    public ConcurrencyControlConfigurer sessionRegistry(SessionRegistry sessionRegistry) {
      SessionManagementConfigurer.this.sessionRegistry = sessionRegistry;
      return this;
    }

  }

}
